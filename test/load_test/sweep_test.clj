(ns load-test.sweep-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [load-test.sweep :as sweep]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.server :as server])
  (:import (java.util.concurrent ExecutionException)))

(def tiny {:sizes [1 4] :requests 8 :trials 2})

(defn- run-tiny []
  (binding [*err* (java.io.StringWriter.)]
    (with-out-str (sweep/run-sweep "test" tiny))))

(deftest paired-sweep
  (let [make-packet request/make-request
        generated (atom 0)
        csv (with-redefs [request/make-request
                          (fn [opts] (swap! generated inc) (make-packet opts))]
              (run-tiny))
        [header & rows] (map #(str/split % #",") (str/split-lines csv))
        samples (map #(zipmap header %) rows)]
    (is (= (* 4 2 2 8) @generated) "Both worker counts reuse the same packets")
    (is (= 32 (count samples)))
    (is (= (set (for [p ["google" "ietf" "rfc" "p384"]
                      b ["1" "4"] w ["1" "2"] t ["1" "2"]]
                  [p b w t]))
           (set (map #(mapv % ["protocol" "batch_size" "workers" "trial"]) samples))))
    (doseq [[a b] (partition 2 samples)]
      (is (= (a "build_ns") (b "build_ns")))
      (is (= (if (= "1" (a "trial")) ["1" "2"] ["2" "1"])
             [(a "workers") (b "workers")])))
    (doseq [row samples]
      (is (= "8" (row "requests")))
      (is (pos? (parse-long (row "elapsed_ns"))))
      (is (pos? (parse-long (row "replies_per_second")))))))

(deftest failed-replies-must-stop-the-run
  (doseq [bad [{:replies [] :rejected 0 :response-failed 0}
               {:replies [nil] :rejected 0 :response-failed 0}
               {:replies [(byte-array 16)] :rejected 1 :response-failed 0}
               {:replies [(byte-array 16)] :rejected 0 :response-failed 1}]]
    (testing (str bad)
      (with-redefs [server/batch-respond (constantly bad)]
        (is (thrown? ExecutionException (run-tiny))))))
  (testing "Checking the sample against the wrong request must fail"
    (let [respond server/batch-respond]
      (with-redefs [server/batch-respond
                    (fn [batch certs] (respond (vec (reverse batch)) certs))]
        (is (thrown? clojure.lang.ExceptionInfo (run-tiny)))))))
