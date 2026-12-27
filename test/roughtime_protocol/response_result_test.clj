(ns roughtime-protocol.response-result-test
  (:require [clojure.test :refer [deftest is]]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as sign]))

(defn- certificates []
  (server/mint-new-certificate-map (.getPrivate (sign/gen-ed25519-kp))))

(deftest count-only-eligible-requests-in-a-failed-version
  (let [certs (dissoc (certificates) 0x8000000c)
        valid (request/make-request {})
        foreign (request/make-request {:public-key (byte-array 32)})
        early (request/make-request {:ver [0x80000002]})
        google (request/make-request {:ver [0]})
        packets [valid foreign early (byte-array 1024) google valid]
        errors (atom [])
        calls (atom 0)
        parse request/parse-request]
    (with-redefs [request/parse-request (fn [packet opts]
                                          (swap! calls inc)
                                          (parse packet opts))]
      (let [{:keys [replies rejected response-failed]}
            (server/batch-respond packets certs {:on-error (fn [v ex] (swap! errors conj [v ex]))})]
        (is (= (count packets) @calls))
        (is (= [false false false false true false] (mapv bytes? replies)))
        (is (= [3 2] [rejected response-failed]))
        (is (= [0x8000000c] (mapv first @errors)))
        (is (instance? clojure.lang.ExceptionInfo (second (first @errors))))))))

(deftest single-and-batch-policy
  (let [certs (certificates)
        early (request/make-request {:ver [0x80000002]})
        single #(server/respond {:request-bytes % :cert-map certs})]
    (is (= {:replies [] :rejected 0 :response-failed 0}
           (server/batch-respond [] certs)))
    (is (= {:replies [nil] :rejected 1 :response-failed 0}
           (single (byte-array 1024))
           (server/batch-respond [early] certs)))
    (let [{:keys [replies rejected response-failed]} (single early)]
      (is (= [true] (mapv bytes? replies)))
      (is (= [0 0] [rejected response-failed])))))

(deftest unexpected-faults-bypass-the-diagnostic-callback
  (let [certs (certificates)
        packet (request/make-request {})
        errors (atom [])
        opts {:on-error (fn [v ex] (swap! errors conj [v ex]))}]
    (doseq [cause [(IllegalStateException. "unexpected signer failure")
                   (ex-info "unexpected signer failure" {})]]
      (with-redefs [sig/sign-srep (fn [& _] (throw cause))]
        (doseq [respond [#(server/respond (assoc opts :request-bytes packet :cert-map certs))
                         #(server/batch-respond [packet packet] certs opts)]]
          (is (identical? cause (try (respond) (catch Exception ex ex)))))))
    (is (empty? @errors))))
