(ns roughtime-protocol.p384-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.cert :as cert]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.merkle :as merkle]
            [roughtime-protocol.p384 :as p384]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as ed]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u])
  (:import (org.bouncycastle.crypto.signers StandardDSAEncoding)
           (org.bouncycastle.jce ECNamedCurveTable)))

(set! *warn-on-reflection* true)

(def ^:private fixtures (edn/read-string (slurp (io/resource "p384/vectors.edn"))))
(def ^:private version (:version fixtures))

(defn- exchange [{:keys [long-term-public-key request response]}]
  (client/response->exchange
   {:server-map {:version-no version :public-key-type "ecdsa-p384"
                 :public-key (u/bytes->b64 (u/hex-string->bytes long-term-public-key))}
    :request-bytes (u/hex-string->bytes request)
    :response-bytes {:bytes (u/hex-string->bytes response)}}))

(deftest published-selectors
  (is (= 2 (count (:srv fixtures))))
  (doseq [{:keys [public-key srv]} (:srv fixtures)]
    (let [raw (u/hex-string->bytes public-key)]
      (is (= 52 (alength raw)))
      (is (= srv (u/bytes->hex-string (srv/srv-value raw)))))))

(deftest published-packets
  (is (= 0x80000384 version))
  (is (= [[0 0] [2 6]] (mapv (juxt :index :path-elements) (:exchanges fixtures))))
  (doseq [{:keys [name index path-elements] :as fixture} (:exchanges fixtures)]
    (testing name
      (let [{:keys [request request-bytes parsed resp-bytes]} (exchange fixture)
            nonce (request "NONC")
            srep (parsed "SREP")]
        (is (= 1024 (alength ^bytes request-bytes)))
        (is (= (+ 500 (* 32 path-elements)) (alength ^bytes (:bytes resp-bytes))))
        (is (= [version] (request "VER") (srep "VERS")))
        (is (= version (srep "VER")))
        (is (= index (parsed "INDX")))
        (is (= (* 32 path-elements) (alength ^bytes (parsed "PATH"))))
        (is (u/bytes= nonce (parsed "NONC")))
        (is (= 32 (alength ^bytes nonce) (compat/required-nonce-length version)))
        ;; Neither request contains SRV. Rebuild the exact framed leaf.
        (is (u/bytes= request-bytes
                      (request/make-request {:ver [version] :nonce nonce :msg-size 1012})))
        (is (:ok (merkle/valid-proof?
                  {:root (srep "ROOT") :index index :path-bytes (parsed "PATH")
                   :leaf-data (compat/merkle-leaf-data version nonce request-bytes)}
                  (compat/merkle-opts version))))))))

(deftest pinned-requests
  (is (= version (compat/outgoing-version [version])))
  (doseq [{:keys [public-key srv]} (:srv fixtures)
          :let [server {:version-no version :public-key-type "ecdsa-p384"
                        :public-key (u/bytes->b64 (u/hex-string->bytes public-key))}
                nonce (byte-array 32)
                packet (client/build-request-packet server nonce)
                message (tlv/decode-rt-message-recursive
                         (:message (packet/decode-packet packet)) :request)]]
    (is (= 1036 (alength ^bytes packet)))
    (is (= [version] (message "VER")))
    (is (= 0 (message "TYPE")))
    (is (= srv (u/bytes->hex-string (message "SRV"))))
    (is (u/bytes= nonce (message "NONC")))))

(deftest raw-request-key-widths
  (let [{:keys [public-key srv]} (first (:srv fixtures))
        padded (u/hex-string->bytes public-key)
        ed-key (u/b64->bytes (:public-key (config/ecosystem "SturdyStatistics-v1")))]
    (doseq [build [#'request/make-request #'request/make-request-msg]]
      (let [selector #(get-in (packet/decode-packet (build %)) [:message "SRV"])]
        (is (= srv (u/bytes->hex-string (selector {:ver [version] :public-key padded}))))
        (is (u/bytes= (srv/srv-value ed-key) (selector {:ver [1] :public-key ed-key})))
        (is (nil? (selector {:ver [version]})))
        (is (nil? (selector {:ver [0x80000009] :public-key padded}))))
      (doseq [[label offers key]
              [["unpadded P-384 point" [version] (u/slice padded 0 49)]
               ["Ed25519 key for P-384" [version] ed-key]
               ["P-384 key for RFC v1" [1] padded]
               ["short key for a mixed draft offer" [0x80000009 0x8000000c] (byte-array 31)]
               ["false as a key" [1] false]
               ["Base64 instead of raw bytes" [version] (u/bytes->b64 padded)]]]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #":public-key"
                              (build {:ver offers :public-key key}))
            (str build " should reject " label))))))

(deftest reject-mixed-schemes
  (doseq [offers [[1 version] [version version] [version 0x90000001]]]
    (is (thrown? clojure.lang.ExceptionInfo (compat/outgoing-version offers))))
  (let [p (:server-map (exchange (first (:exchanges fixtures))))
        ed (config/ecosystem "SturdyStatistics-v1")]
    (doseq [bad [(assoc ed :public-key-type "ecdsa-p384")
                 (assoc ed :version-no version)
                 (assoc p :version-no 1)
                 (assoc p :public-key (:public-key ed))
                 (dissoc p :public-key-type)
                 (assoc p :public-key (u/bytes->b64 (byte-array 52)))]]
      (is (thrown? clojure.lang.ExceptionInfo (client/build-request-packet bad nil))))))

(deftest server-stays-ed25519
  (is (not (contains? config/supported-versions-set version)))
  (is (not (some #{version} (compat/advertised-versions 1))))
  (is (= 1 (compat/choose-version [1 version])))
  (is (= config/fallback-version (compat/choose-version [version])))
  (let [key (.getPrivate (ed/gen-ed25519-kp))]
    (doseq [sign [sig/sign-dele sig/sign-srep]]
      (is (thrown? clojure.lang.ExceptionInfo
                   (sign (byte-array 1) key {:version version}))))))

(defn- decode-key [hex]
  (p384/decode-public-key (u/hex-string->bytes hex)))

(deftest published-keys
  (is (= 5 (count (:keys fixtures))))
  (doseq [hex (:keys fixtures)]
    (is (= "EC" (.getAlgorithm ^java.security.PublicKey (decode-key hex)))))
  (let [key (u/hex-string->bytes (first (:keys fixtures)))]
    (doseq [length [0 49 51 53]]
      (is (thrown? IllegalArgumentException (p384/decode-public-key (u/slice key 0 length)))))
    (doseq [i [49 50 51]]
      (let [bad (aclone key)]
        (aset-byte bad i 1)
        (is (thrown? IllegalArgumentException (p384/decode-public-key bad)))))))

(deftest published-signature-inputs
  (doseq [[tag kind verify other] [[:dele :delegation sig/verify-dele? sig/verify-srep?]
                                  [:srep :response sig/verify-srep? sig/verify-dele?]]
          :let [cases (kind fixtures)]]
    (is (= 2 (count cases)))
    (doseq [{:keys [context message public-key signature]} cases
            :let [key (decode-key public-key)
                  data (u/hex-string->bytes message)
                  sig (u/hex-string->bytes signature)]]
      (is (= context (u/bytes->hex-string (tag (compat/signature-contexts version)))))
      (is (true? (verify data key sig {:version version})))
      (is (false? (other data key sig {:version version}))))))

(deftest published-rejections
  (is (= 5 (count (:negative fixtures))))
  (doseq [{:keys [name reason public-key signature signed-bytes]} (:negative fixtures)]
    (testing name
      (if (= :high-s reason)
        (is (false? (p384/verify-with-context (byte-array 0) (u/hex-string->bytes signed-bytes)
                                             (decode-key public-key) (u/hex-string->bytes signature))))
        (is (thrown? IllegalArgumentException (decode-key public-key)))))))

(deftest certificate-validates-delegated-point
  (let [{:keys [public-key message signature]} (first (:delegation fixtures))
        key (decode-key public-key)
        dele (u/hex-string->bytes message)
        verify (fn [data]
                 (cert/verify-cert?
                  (tlv/encode-rt-message {"DELE" data "SIG" (u/hex-string->bytes signature)})
                  key {:version version}))
        fields (tlv/decode-rt-message dele)]
    (is (u/bytes= (fields "PUBK") (:pubk (verify dele))))
    ;; Isolate the key check from the signature over DELE.
    (with-redefs [sig/verify-dele? (constantly true)]
      (is (nil? (verify (tlv/encode-rt-message (assoc fields "PUBK" (byte-array 52)))))))))

(deftest invalid-signature-encodings
  (let [{:keys [public-key signature message]} (first (:response fixtures))
        key (decode-key public-key)
        data (u/hex-string->bytes message)
        sig (u/hex-string->bytes signature)
        order (.getN (ECNamedCurveTable/getParameterSpec "secp384r1"))
        r (BigInteger. 1 sig 0 48)
        s (BigInteger. 1 sig 48 48)
        der (.encode StandardDSAEncoding/INSTANCE order r s)]
    (doseq [bad [der (u/slice sig 0 95) (u/slice sig 0 97) (byte-array 0)]]
      (is (false? (sig/verify-srep? data key bad {:version version}))))
    (doseq [offset [0 48]
            value [(byte-array 48) (u/slice (.toByteArray order) 1 49)]]
      (let [bad (aclone sig)]
        (System/arraycopy value 0 bad offset 48)
        (is (false? (sig/verify-srep? data key bad {:version version})))))))

(deftest replay-published-exchanges
  (doseq [{:keys [name midpoint radius] :as fixture} (:exchanges fixtures)]
    (testing name
      (let [x (exchange fixture)]
        (when (is (= :ok (client/validate-response x)))
          (let [{:keys [response-version midp radi-micros]} (client/process-time x)]
            (is (= version response-version))
            (is (= midpoint midp))
            (is (= (* 1000000 radius) radi-micros))))))))

(deftest require-an-explicit-p384-pin
  (let [x (exchange (first (:exchanges fixtures)))
        wrong-key (u/bytes->b64 (u/hex-string->bytes (first (:keys fixtures))))]
    (doseq [bad [(update x :server-map dissoc :public-key-type)
                 (assoc-in x [:server-map :public-key-type] "ed25519")
                 (assoc-in x [:server-map :version-no] 1)
                 (update x :server-map dissoc :version-no)
                 (assoc-in x [:request "VER"] [1])
                 (assoc-in x [:request "VER"] [1 version])]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"P-384" (client/validate-response bad))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid delegation signature"
                          (client/validate-response (assoc-in x [:server-map :public-key] wrong-key))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"PUBK"
                          (client/validate-response
                           (assoc-in x [:parsed "CERT" "DELE" "PUBK"] (byte-array 52)))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"public-key"
                          (client/validate-response (assoc-in x [:server-map :public-key]
                                                              (u/bytes->b64 (byte-array 52)))))))
  (testing "even a valid Ed25519 exchange must agree with its pin"
    (let [{:keys [public-key request response]}
          (first (:responses (edn/read-string (slurp (io/resource "rfc10049/erratum-9238.edn")))))
          x (client/response->exchange
             {:request-bytes (u/b64->bytes request)
              :response-bytes {:bytes (u/b64->bytes response)}
              :server-map {:version-no 1 :public-key-type "ed25519" :public-key public-key}})]
      (is (= :ok (client/validate-response x)))
      (doseq [bad [(assoc-in x [:server-map :version-no] version)
                   (assoc-in x [:server-map :public-key-type] "ecdsa-p384")
                   (assoc-in x [:request "VER"] [version])]]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"P-384" (client/validate-response bad)))))))

(defn- flip-byte [^bytes bs]
  (let [copy (aclone bs)]
    (aset-byte copy 0 (unchecked-byte (bit-xor 1 (aget copy 0))))
    copy))

(deftest reject-tampered-packet
  (let [{:keys [server-map request-bytes resp-bytes]} (exchange (second (:exchanges fixtures)))
        wire (:message (packet/decode-packet (:bytes resp-bytes) :min-size-bytes 0))
        cert (tlv/decode-rt-message (wire "CERT"))
        verify (fn [fields]
                 (client/validate-response
                  (client/response->exchange
                   {:server-map server-map :request-bytes request-bytes
                    :response-bytes {:bytes (packet/encode-packet (tlv/encode-rt-message fields))}})))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid delegation signature"
                          (verify (assoc wire "CERT" (tlv/encode-rt-message (update cert "SIG" flip-byte))))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid exchange signature"
                          (verify (update wire "SIG" flip-byte))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Failed ROOT check"
                          (verify (update wire "PATH" flip-byte))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"NONC"
                          (verify (update wire "NONC" flip-byte))))))
