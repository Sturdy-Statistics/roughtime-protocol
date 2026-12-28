(ns roughtime-protocol.core-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.sign :as sign]
   [roughtime-protocol.util :as u]
   [roughtime-protocol.request :as rq]
   [roughtime-protocol.server :as server]
   [roughtime-protocol.client :as client]))

(set! *warn-on-reflection* true)

(defn- assert-not-throws!
  "Asserts that (f) does not throw; returns f's value."
  [msg f]
  (try
    (f)
    (catch Throwable t
      (is false (str msg "\nThrew: " (.getClass t) "\n" (.getMessage t)))
      ::threw)))

(deftest end-to-end-roundtrip-test
  (testing "RoughTime end-to-end request/response/validation across supported versions"
    (let [lt!!     (sign/gen-ed25519-kp)
          lt-pub   (.getPublic lt!!)
          lt-prv!! (.getPrivate lt!!)

          public-key (-> lt-pub sign/public-key->raw-pub32)

          cert-map   (server/mint-new-certificate-map lt-prv!!)]

      (doseq [ver config/supported-versions]
        (testing (format "ver=0x%08x" ver)
          (let [req-bytes (rq/make-request
                           {:ver [ver]
                            :msg-size 1024
                            :public-key public-key})

                {:keys [replies rejected response-failed]}
                (server/respond {:request-bytes req-bytes :cert-map cert-map})

                exchange  (client/response->exchange
                           {:request-bytes   req-bytes
                            :response-bytes  {:bytes (first replies)}
                            :server-map      {:public-key (u/bytes->b64 public-key)}})]

            (is (= [1 0 0] [(count replies) rejected response-failed]))
            ;; validate-response throws on failure, so assert it doesn't throw
            (assert-not-throws! "Response validation should not throw"
                                #(client/validate-response exchange))
            (let [raw-radius (get-in exchange [:parsed "SREP" "RADI"])
                  result (client/process-time exchange)]
              (is (= ver (:response-version result)))
              (is (= (if (#{0 0x80000001 0x80000002 0x80000003 0x80000004 0x80000006} ver)
                       10000000 10) raw-radius))
              (is (= 10000000 (:radi-micros result))))))))))
