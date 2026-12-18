;; Count completed client operations strictly between confirmed sidecar stop or IP gate closure and
;; the invocation of restart. Ignore the nemesis's own :info events.
(require '[clojure.edn :as edn])
(doseq [root *command-line-args*]
  (let [events (edn/read-string (slurp (str root "/events.edn")))
        clients (remove #(= :nemesis (:process %)) events)
        stopped (:index (first (filter #(#{:sidecars-stopped :gates-closed} (:value %)) events)))
        resume (:index (first (filter #(= :direct (:f %)) events)))
        window (filter #(< stopped (:index %) resume) clients)
        summary {:clients (frequencies (map :type clients))
                 :disconnected (frequencies (map :type window))
                 :disconnected-ok (frequencies (map :f (filter #(= :ok (:type %)) window)))}]
    (spit (str root "/counts.edn") (pr-str summary))
    (println root summary)))
