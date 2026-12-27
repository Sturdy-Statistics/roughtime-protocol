(ns roughtime-protocol.draft02-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.merkle :as merkle]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.response :as response]
            [roughtime-protocol.server :as server]
            [roughtime-protocol.sign :as sign]
            [roughtime-protocol.srep :as srep]
            [roughtime-protocol.util :as u]))

;; Independent OpenSSL vectors. The two digests have the same output size.
(def ^:private nonce (byte-array (range 64)))
(def ^:private truncated "2693d5027f888fc75555909863d3d832a8472a8a5a2cc18939ce89964be8af02")
(def ^:private sha512-256 "50321621d605380389e29d9a199e6d21199d1c51bcd1d99159054ee581679b46")

(deftest single-request-roots
  (let [lt    (sign/gen-ed25519-kp)
        certs (server/mint-new-certificate-map (.getPrivate lt))
        pub   (u/bytes->b64 (sign/public-key->raw-pub32 (.getPublic lt)))]
    (doseq [[version expected] [[0x80000001 truncated]
                                [0x80000002 sha512-256]
                                [0x80000003 truncated]]]
      (testing (u/long->hex version)
        (let [req (request/make-request {:ver [version] :nonce nonce})
              exchange (fn [reply]
                         (client/response->exchange {:request-bytes req
                                                     :response-bytes {:bytes reply}
                                                     :server-map {:public-key pub}}))
              {[reply] :replies} (server/respond {:request-bytes req :cert-map certs})
              parsed (:parsed (exchange reply))
              opts {:chosen-version version :request-packet req :nonce nonce
                    :online-prv (:online-prv!! certs) :cert-bytes (get certs version)}
              signed (fn [hex]
                       (let [srep (srep/srep-bytes (u/hex-string->bytes hex)
                                                   {:version version :nonce nonce})]
                         (exchange (response/response-bytes (assoc opts :srep-bytes srep)))))]
          (is (zero? (get parsed "INDX")))
          (is (empty? (get parsed "PATH")))
          (is (= expected (u/bytes->hex-string (get-in parsed ["SREP" "ROOT"]))))
          (is (= expected (-> (response/response-bytes opts) exchange
                               (get-in [:parsed "SREP" "ROOT"]) u/bytes->hex-string)))
          (is (= :ok (client/validate-response (signed expected))))
          (when (= version 0x80000002)
            (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Failed ROOT check"
                                  (client/validate-response (signed truncated))))))))))

(deftest draft-02-internal-nodes
  ;; Test Merkle primitives directly. Draft 02 signs each NONC separately.
  (let [opts (compat/merkle-opts 0x80000002)
        leaves [nonce (byte-array (range 64 128))]
        right "8dcc57f49a655bb63e914b6805fae32a4056cfd6554b3118cc664702f68d5d94"
        parent "603be63da53b79760b78ed3870ad5f7e1eab3a975f2cb0bd6f5194c2c1aca6b9"
        {:keys [root paths]} (merkle/build-all leaves opts)]
    (is (= parent (u/bytes->hex-string root)))
    (is (= parent (u/bytes->hex-string (merkle/compute-root leaves opts))))
    (doseq [[i sibling] [[0 right] [1 sha512-256]]]
      (let [proof {:root (u/hex-string->bytes parent) :leaf-data (leaves i)
                   :index i :path-bytes (u/hex-string->bytes sibling)}]
        (is (= sibling (u/bytes->hex-string (paths i))))
        (is (= sibling (u/bytes->hex-string (merkle/build-path leaves i opts))))
        (is (:ok (merkle/valid-proof? proof opts)))
        (is (false? (:ok (merkle/valid-proof? (assoc proof :index (- 1 i)) opts))))))))
