;; Real Clojure jepsen.core test driver for Bedrock-Verified Raft Write-Back sqlite-mvcc.
;; Runs Knossos WGL (:cas) and Elle strict-serializable (:elle) against 3 real OS node
;; processes + 1 loopback HTTP/1.1 S3 server under partitions, SIGKILLs, S3 outages,
;; full-cluster crash-restart, and post-run unmodified `sqlite-mvcc "s3://..."` verification.

(require '[jepsen.core :as j]
         '[jepsen.tests :as tests]
         '[jepsen.db :as db]
         '[jepsen.client :as client]
         '[jepsen.nemesis :as nem]
         '[jepsen.generator :as gen]
         '[jepsen.checker :as checker]
         '[jepsen.history :as h]
         '[knossos.model :as model]
         '[elle.list-append :as elle]
         '[clojure.string :as str]
         '[clojure.edn :as edn])

(import '(java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
        '(java.net URI)
        '(java.time Duration)
        '(java.io File))

(def base (System/getenv "RAFT_ROOT"))
(def kind (keyword (first *command-line-args*)))
(def seed (Long/parseLong (second *command-line-args*)))
(def s3-port (Integer/parseInt (or (System/getenv "RAFT_S3_PORT") "23100")))
(def base-raft-port (Integer/parseInt (or (System/getenv "RAFT_BASE_PORT") "24100")))
(def base-http-port (Integer/parseInt (or (System/getenv "RAFT_HTTP_PORT") "25100")))
(def flush-ms (or (System/getenv "RAFT_FLUSH_MS") "250"))
(def prefix (str "jepsen-" (name kind) "-" seed))
(def s3-uri (str "s3://mvcc/" prefix "?endpoint=http://127.0.0.1:" s3-port
                 "&access_key=ak&secret_key=sk&path_style=1"))
(def nodes ["1" "2" "3"])
(def procs (atom {}))

(defn launch [k args]
  (let [pb (ProcessBuilder. ^java.util.List args)]
    (.redirectErrorStream pb true)
    (.redirectOutput pb (java.lang.ProcessBuilder$Redirect/appendTo (File. (str k ".log"))))
    (swap! procs assoc k (.start pb))))

(defn stop [k]
  (when-let [p (get @procs k)]
    (.destroyForcibly p)
    (.waitFor p)
    (swap! procs dissoc k)))

(defn start-node [n]
  (launch n [(str base "/build/raft-jepsen-node")
             (str "data-" n)
             s3-uri
             prefix
             n
             (str base-raft-port)
             (str base-http-port)
             (str (count nodes))
             flush-ms]))

(def http (.build (doto (HttpClient/newBuilder)
                    (.version java.net.http.HttpClient$Version/HTTP_1_1))))

(defn http-post [port path body timeout-ms]
  (try
    (let [url (URI/create (str "http://127.0.0.1:" port "/" path))
          req (-> (HttpRequest/newBuilder url)
                  (.timeout (Duration/ofMillis timeout-ms))
                  (.POST (HttpRequest$BodyPublishers/ofString body))
                  .build)
          resp (.send http req (HttpResponse$BodyHandlers/ofString))]
      (when (= 200 (.statusCode resp))
        (.body resp)))
    (catch Exception _ nil)))

(defn node-req [n path body]
  (http-post (+ base-http-port (parse-long n)) path body 1500))

(defn s3-admin [path]
  (http-post s3-port path "" 1500))

(defn until [f]
  (loop [i 0]
    (or (f)
        (when (< i 160)
          (Thread/sleep 50)
          (recur (inc i))))))

(defn leader []
  (or (until #(some (fn [n]
                      (when (str/starts-with? (or (node-req n "status" "") "") "Leader")
                        n))
                    nodes))
      (throw (Exception. "no leader elected"))))

(def database
  (reify db/DB
    (setup! [_ _ n] (start-node n))
    (teardown! [_ _ n] (stop n))))

(def serial (atom 0))

(defn encode-op [{:keys [f value]}]
  (let [id (str "op-" (swap! serial inc))]
    (case f
      :read  (str "id=" id "&f=read")
      :write (str "id=" id "&f=write&v=" value)
      :cas   (str "id=" id "&f=cas&v=" (first value) "&w=" (second value))
      :txn   (let [[[_ k v] [_ k2]] value]
               (str "id=" id "&f=txn&k=" k "&v=" v "&k2=" k2)))))

(def cached (atom "1"))

(def clients
  (reify client/Client
    (open! [this _ _] this)
    (setup! [this _] this)
    (teardown! [_ _])
    (close! [_ _])
    (invoke! [_ _ op]
      (let [body (encode-op op)
            deadline (+ (System/nanoTime) 10000000000)
            reply (loop []
                    (or (node-req @cached "op" body)
                        (when (< (System/nanoTime) deadline)
                          (Thread/sleep 40)
                          (try (reset! cached (leader)) (catch Exception _))
                          (recur))))]
        (cond
          (not reply)      (assoc op :type :info :error :timeout)
          (= reply "fail") (assoc op :type :fail)
          :else            (assoc op :type :ok :value
                                  (case (:f op)
                                    :read (parse-long (str/trim reply))
                                    :txn  (assoc-in (:value op) [1 2] (edn/read-string reply))
                                    (:value op))))))))

(defn fault [n q]
  (assert (some? (node-req n (str "fault?" q) "")) (str "fault failed: " n " " q)))

(def executed (atom []))

(def faults
  (reify nem/Nemesis
    (setup! [this _] (leader) this)
    (teardown! [_ _])
    (invoke! [_ _ op]
      (let [result
            (case (:f op)
              :partition
              (let [n (leader)]
                (fault n "cut=1")
                (Thread/sleep 1500)
                (fault n "cut=0")
                {:partitioned n})

              :kill
              (let [n (leader)]
                (stop n)
                (Thread/sleep 1200)
                (start-node n)
                {:killed n})

              :bucket-offline
              (do
                (assert (some? (s3-admin "_admin/offline?v=1")))
                (Thread/sleep 1200)
                :s3-down)

              :kill-while-bucket-offline
              (let [n (leader)]
                (stop n)
                (Thread/sleep 1200)
                (assert (some? (s3-admin "_admin/offline?v=0")))
                (start-node n)
                {:killed-offline n :s3 :restored})

              :disconnect
              (do
                (doseq [n nodes] (fault n "cut=1"))
                :gates-closed)

              :reconnect
              (do
                (doseq [n nodes] (fault n "cut=0"))
                :gates-open)

              :kill-all-restart
              (do
                (doseq [n nodes] (stop n))
                (Thread/sleep 400)
                (doseq [n nodes] (start-node n))
                {:restarted-all (leader)}))]
        (swap! executed conj (:f op))
        (assoc op :value result)))))

(def schedule
  [[:partition 0.8]
   [:kill 1.0]
   [:bucket-offline 0.8]
   [:kill-while-bucket-offline 0.6]
   [:disconnect 0.8]
   [:reconnect 1.6]
   [:kill-all-restart 1.0]])

(def rng (java.util.Random. seed))

(def workload
  (mapv (fn [i]
          (if (= kind :elle)
            (let [k (.nextInt rng 3)]
              {:f :txn :value [[:append k i] [:r (mod (inc k) 3) nil]]})
            (let [v (.nextInt rng 8)]
              (case (.nextInt rng 3)
                0 {:f :read}
                1 {:f :write :value v}
                2 {:f :cas :value [v (.nextInt rng 8)]}))))
        (range 1 601)))

(def analysis
  (reify checker/Checker
    (check [_ test history opts]
      (let [history (h/client-ops history)]
        (if (= kind :elle)
          (elle/check {:consistency-models [:strict-serializable]} history)
          (checker/check (checker/linearizable {:model (model/cas-register 0) :algorithm :wgl})
                         test history opts))))))

(defn verify-native-s3 [history results]
  ;; Flush final leader to S3 and read directly with unmodified `build/sqlite-mvcc` CLI!
  (let [l (leader)]
    (assert (some? (until #(node-req l "flush" ""))) "final flush failed")
    (let [ok-writes (count (filter #(and (= :ok (:type %))
                                         (#{:write :cas :txn} (:f %)))
                                   history))
          info-writes (count (filter #(and (= :info (:type %))
                                           (#{:write :cas :txn} (:f %)))
                                     history))
          sql (if (= kind :elle)
                "SELECT (SELECT COUNT(*) FROM _dedup), (SELECT COUNT(DISTINCT v) FROM items);"
                "SELECT (SELECT COUNT(*) FROM _dedup), (SELECT v FROM reg WHERE k=0);")
          pb (ProcessBuilder. ^java.util.List [(str base "/build/sqlite-mvcc") s3-uri sql])
          _ (.redirectErrorStream pb true)
          p (.start pb)
          out (str/trim (slurp (.getInputStream p)))
          rc (.waitFor p)]
      (println :native-s3-cli-rc rc :output out :jepsen-ok-writes ok-writes)
      (assert (= 0 rc) (str "native sqlite-mvcc s3:// read failed: " out))
      (let [last-line (last (str/split-lines out))
            parts (str/split last-line #"\|")
            s3-dedup (parse-long (first parts))
            s3-val (parse-long (second parts))]
        (assert (>= s3-dedup ok-writes)
                (str "S3 missing committed writes! s3-dedup=" s3-dedup " < ok-writes=" ok-writes))
        (when (= kind :elle)
          (assert (>= s3-val ok-writes)
                  (str "S3 items mismatch! s3-distinct-items=" s3-val " < ok-writes=" ok-writes)))
        (when (and (= kind :cas) (zero? info-writes) (some? (:model results)))
          (assert (= s3-val (:value (:model results)))
                  (str "S3 final register mismatch! s3=" s3-val " model=" (:value (:model results)))))
        {:s3-dedup s3-dedup :s3-val s3-val :raw last-line :ok-writes ok-writes}))))

(defn check-disconnect-window [history]
  (let [events (vec (map #(into {} %) history))
        clients (remove #(= :nemesis (:process %)) events)
        stopped (:index (first (filter #(= :gates-closed (:value %)) events)))
        resume (:index (first (filter #(= :reconnect (:f %)) events)))
        invoked-during (set (map :process (filter #(and (< stopped (:index %) resume)
                                                        (= :invoke (:type %)))
                                                  clients)))
        completed-during (filter #(and (< stopped (:index %) resume)
                                       (#{:ok :fail} (:type %))
                                       (contains? invoked-during (:process %)))
                                 clients)]
    {:clients (frequencies (map :type clients))
     :invoked-during-disconnect (count invoked-during)
     :completed-during-disconnect (count completed-during)}))

(defn run []
  (launch "s3" [(str base "/build/raft-jepsen-s3") (str s3-port)])
  (assert (some? (until #(s3-admin "_admin/stats"))) "s3 server failed to start")
  (let [test (j/run! (merge tests/noop-test
                            {:name (str "mvcc-bedrock-raft-" (name kind))
                             :nodes nodes
                             :ssh {:dummy? true}
                             :concurrency 5
                             :db database
                             :client clients
                             :nemesis faults
                             :checker analysis
                             :seed seed
                             :generator (gen/clients
                                          (gen/delay 0.02 workload)
                                          (mapcat (fn [[f dt]] [(gen/sleep dt) {:type :info :f f}])
                                                  schedule))}))
        history (:history test)
        results (:results test)
        disc (check-disconnect-window history)
        s3-stats (s3-admin "_admin/stats")]
    (spit "verdict.edn" (pr-str {:kind kind :seed seed :executed @executed
                                 :disconnect disc :s3-stats s3-stats :results results}))
    (println :verdict (:valid? results) :executed @executed :disconnect disc)
    (println :s3-stats (str/trim (or s3-stats "")))
    ;; Restart nodes briefly so any unflushed tail from the final 250ms window flushes to S3,
    ;; then verify unmodified `build/sqlite-mvcc "s3://..."` reads every committed write directly.
    (doseq [n nodes] (start-node n))
    (let [s3v (verify-native-s3 history results)]
      (println :native-s3-verified s3v)
      (and (true? (:valid? results))
           (= @executed (mapv first schedule))
           (> (:invoked-during-disconnect disc) 0)
           (= 0 (:completed-during-disconnect disc))))))

(System/exit
  (try
    (if (run) 0 1)
    (catch Throwable e
      (.printStackTrace e)
      2)
    (finally
      (doseq [k (keys @procs)] (stop k)))))
