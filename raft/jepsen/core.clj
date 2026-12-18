;; Run through core.sh. Jepsen owns lifecycle, client workers, generator, nemesis and analysis.
(require '[jepsen.core :as j] '[jepsen.tests :as tests] '[jepsen.db :as db]
         '[jepsen.client :as client] '[jepsen.nemesis :as nem] '[jepsen.generator :as gen]
         '[jepsen.checker :as checker] '[jepsen.history :as h] '[knossos.model :as model]
         '[elle.list-append :as elle] '[clojure.string :as str] '[clojure.edn :as edn])
(import '(java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
        '(java.net URI) '(java.time Duration) '(java.io File))
(def base (System/getenv "RAFT_ROOT"))
(def kind (keyword (first *command-line-args*)))
(def seed (Long/parseLong (second *command-line-args*)))
(def nodes ["1" "2" "3" "4"])
(def transport (or (System/getenv "RAFT_TRANSPORT") "iroh"))
(assert (#{"ip" "iroh"} transport))
(def procs (atom {}))
(defn launch [key args]
  (let [pb (ProcessBuilder. ^java.util.List args)]
    (.put (.environment pb) "RAFT_TRANSPORT" transport)
    (.put (.environment pb) "RAFT_JEPSEN" "1")
    (.redirectErrorStream pb true)
    (.redirectOutput pb (java.lang.ProcessBuilder$Redirect/appendTo (File. (str key ".log"))))
    (swap! procs assoc key (.start pb))))
(defn stop [key]
  (when-let [p (get @procs key)] (.destroyForcibly p) (.waitFor p) (swap! procs dissoc key)))
(defn node [n] (launch n [(str base "/build/raft-node") (str "data-" n) "http://127.0.0.1:23000/mvcc/core" n]))
(def http (.build (doto (HttpClient/newBuilder) (.version java.net.http.HttpClient$Version/HTTP_1_1))))
(defn req [n path body]
  (try (let [url (URI/create (str "http://127.0.0.1:" (+ 22000 (parse-long n)) "/" path))
             request (-> (HttpRequest/newBuilder url) (.timeout (Duration/ofMillis 1200))
                         (.POST (HttpRequest$BodyPublishers/ofString body)) .build)
             r (.send http request (HttpResponse$BodyHandlers/ofString))]
         (when (= 200 (.statusCode r)) (.body r)))
       (catch java.io.IOException _ nil)))
(defn until [f] (loop [i 0] (or (f) (when (< i 100) (Thread/sleep 50) (recur (inc i))))))
(defn leader [] (or (until #(some (fn [n] (when (str/starts-with? (or (req n "status" "") "") "Leader") n)) nodes)) (throw (Exception. "no leader"))))
(def database (reify db/DB
  (setup! [_ _ n] (node n))
  (teardown! [_ _ n] (stop n))))
(def serial (atom 0))
(defn command [{:keys [f value]}]
  (let [ops (case f
     :read "{\"F\":\"read\"}"
     :write (format "{\"F\":\"write\",\"V\":%d}" value)
     :cas (apply format "{\"F\":\"cas\",\"V\":%d,\"W\":%d}" value)
     :txn (let [[[_ k v] [_ k2]] value] (format "{\"F\":\"append\",\"K\":%d,\"V\":%d},{\"F\":\"list\",\"K\":%d}" k v k2)))]
    (format "{\"ID\":\"core-%d\",\"Ops\":[%s]}" (swap! serial inc) ops)))
(def cached (atom "1"))
(def clients (reify client/Client
  (open! [this _ _] this) (setup! [this _] this) (teardown! [_ _]) (close! [_ _])
  (invoke! [_ _ op]
    (let [body (command op) deadline (+ (System/nanoTime) 8000000000)
          reply (loop [] (or (req @cached "op" body)
                            (when (< (System/nanoTime) deadline)
                              (Thread/sleep 30) (reset! cached (leader)) (recur))))]
      (cond (not reply) (assoc op :type :info :error :timeout)
            (= reply "fail") (assoc op :type :fail)
            :else (assoc op :type :ok :value (case (:f op)
                     :read (parse-long reply)
                     :txn (assoc-in (:value op) [1 2] (edn/read-string (second (str/split reply #";"))))
                     (:value op))))))))
(defn fault [n q] (assert (some? (req n (str "fault?" q) "")) (str n " " q)))
(defn member [action] (req (leader) (str "membership?id=4&action=" action) ""))
(def executed (atom []))
(def faults (reify nem/Nemesis
  (setup! [this _]
    ;; Gate normal fault start on actual leader + learner 4 readiness (up to 15s)
    ;; so all 9 fault phases reliably execute rather than racing startup discovery.
    (leader)
    (let [ready (loop [i 0]
                  (let [s (req "4" "status" "")]
                    (if (and s (>= (parse-long (second (str/split s #" "))) 1))
                      true
                      (when (< i 300) (Thread/sleep 50) (recur (inc i))))))]
      (assert ready "learner 4 did not become ready within 15s"))
    this)
  (teardown! [_ _])
  (invoke! [_ _ op]
    (let [result (case (:f op)
      :promote-isolated (do (fault "4" "cut=1")
                            ;; Advance leader applied index strictly past isolated learner 4
                            (req (leader) "op" "{\"ID\":\"iso-advance\",\"Ops\":[{\"F\":\"write\",\"K\":99,\"V\":1}]}")
                            (try (assert (nil? (member "promote"))) :refused (finally (fault "4" "cut=0"))))
      :config-crash (let [n (leader) p (get @procs n) marker (str "data-" n "/crash-config")]
                      (spit marker "armed")
                      (try
                        (req n "membership?id=4&action=promote" "")
                        (assert (.waitFor p 3 java.util.concurrent.TimeUnit/SECONDS) "config fault did not fire")
                        (assert (= 86 (.exitValue p)))
                        (let [next (leader)] (node n) {:exited n :new-leader next})
                        (finally (.delete (File. marker)))))
      :promote (or (until #(member "promote")) (throw (Exception. "promotion failed")))
      :partition (let [n (leader)] (fault n "cut=1") (Thread/sleep 1300) (fault n "cut=0") n)
      :demote (or (until #(member "demote")) (throw (Exception. "demotion failed")))
      :disconnect (do (doseq [n nodes] (fault n "cut=1")) :gates-closed)
      :direct (do (doseq [n nodes] (fault n "cut=0")) :gates-open)
      :kill (let [n (leader)] (stop n) (Thread/sleep 1000) (node n) n)
      :bucket (do (doseq [n nodes] (fault n "bucket=1")) (Thread/sleep 1000)
                  (doseq [n nodes] (fault n "bucket=0")) :healed))]
      (swap! executed conj (:f op)) (assoc op :value result)))))
(def schedule [[:promote-isolated 1] [:config-crash 0.6] [:promote 0.8] [:partition 0.4] [:demote 0.5]
               [:disconnect 0.5] [:direct 2] [:kill 0.7] [:bucket 1]])
(def rng (java.util.Random. seed))
(def workload (mapv (fn [i] (if (= kind :elle)
  (let [k (.nextInt rng 3)] {:f :txn :value [[:append k i] [:r (mod (inc k) 3) nil]]})
  (let [v (.nextInt rng 8)] (case (.nextInt rng 3) 0 {:f :read} 1 {:f :write :value v} 2 {:f :cas :value [v (.nextInt rng 8)]})))) (range 1 801)))
(def analysis (reify checker/Checker
  (check [_ test history opts]
    (let [history (h/client-ops history)]
      (if (= kind :elle) (elle/check {:consistency-models [:strict-serializable]} history)
        (checker/check (checker/linearizable {:model (model/cas-register 0) :algorithm :wgl}) test history opts))))))
(defn run []
 (launch "bucket" [(str base "/build/raft-bucket")])
 (let [test (j/run! (merge tests/noop-test {:name (str "mvcc-" (name kind)) :nodes nodes :ssh {:dummy? true}
         :concurrency 3 :db database :client clients :nemesis faults :checker analysis :seed seed
         :generator (gen/clients (gen/delay 0.022 workload)
                         (mapcat (fn [[f dt]] [(gen/sleep dt) {:type :info :f f}]) schedule))}))
       history (:history test) results (:results test)]
    (spit "events.edn" (pr-str (mapv #(into {} %) history)))
    (spit "verdict.edn" (pr-str {:transport transport :seed seed :executed @executed :results results}))
    (println :verdict (:valid? results) :executed @executed)
    (and (true? (:valid? results)) (= @executed (mapv first schedule)))))
(System/exit (try (if (run) 0 1) (catch Throwable e (.printStackTrace e) 2) (finally (doseq [k (keys @procs)] (stop k)))))
