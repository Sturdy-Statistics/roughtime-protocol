;; Run from the project root with clojure -M:benchmark plots/summarize.clj
(require '[clojure.string :as str]
         '[load-test.sweep :as sweep])

(def data-dir "plots/data/response/")

(defn read-run [machine profiles run]
  ;; The sweep emits unquoted numbers and fixed labels, with no embedded commas.
  (let [path (str data-dir machine "-" run ".csv")
        [header & lines] (str/split-lines (slurp path))
        columns (mapv keyword (str/split header #","))
        rows (mapv #(zipmap columns (str/split % #",")) lines)
        key-fields (juxt :protocol :version :batch_size :workers :trial)
        expected (set (for [[p v] profiles, b sweep/sizes, w [1 2], t (range 1 5)]
                        [p (format "0x%08x" v) (str b) (str w) (str t)]))]
    (when-not (and (= (count expected) (count rows))
                   (= expected (set (map key-fields rows)))
                   (every? #(and (= machine (:machine %)) (= "65536" (:requests %))) rows))
      (throw (ex-info "Expected a complete four-trial sweep" {:file path})))
    rows))

(defn rates [rows workers]
  (let [values (sort (for [r rows :when (= workers (:workers r))]
                       (parse-long (:replies_per_second r))))]
    ;; The median of eight observations is the mean of the middle pair.
    [(/ (+ (nth values 3) (nth values 4)) 2.0) (first values) (last values)]))

(defn summarize [machine profiles]
  (let [rows (mapcat #(read-run machine profiles %) [1 2])
        cases (group-by (juxt :protocol :batch_size) rows)
        header "machine,protocol,version,batch_size,reply_bytes,median_1w,min_1w,max_1w,median_2w,min_2w,max_2w,speedup"
        lines (for [[p v] profiles, b sweep/sizes
                    :let [samples (cases [p (str b)])
                          one (rates samples "1")
                          two (rates samples "2")
                          speedup (/ (Math/round (* 10000.0 (/ (first two) (first one)))) 10000.0)]]
                (str/join "," (concat [machine p (format "0x%08x" v) b (:reply_bytes (first samples))]
                                      one two [speedup])))]
    (spit (str data-dir machine "-summary.csv") (str/join "\n" (concat [header] lines [""])))))

(doseq [machine ["m5" "graviton2"]]
  (summarize machine sweep/profiles))

;; The Go comparison covers only the three shared Ed25519 protocols.
(summarize "m5-go" (remove #(= "p384" (first %)) sweep/profiles))
