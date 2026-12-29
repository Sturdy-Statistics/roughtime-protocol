(ns roughtime-protocol.p384-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.cert :as cert]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.merkle :as merkle]
            [roughtime-protocol.p384 :as p384]
            [roughtime-protocol.packet :as packet]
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
                      (packet/encode-packet
                       (tlv/encode-rt-message
                        {"VER" (e/long->uint32-le version) "TYPE" (e/long->uint32-le 0)
                         "NONC" nonce (compat/pad-tag version) (byte-array 940)}))))
        (is (:ok (merkle/valid-proof?
                  {:root (srep "ROOT") :index index :path-bytes (parsed "PATH")
                   :leaf-data (compat/merkle-leaf-data version nonce request-bytes)}
                  (compat/merkle-opts version))))))))

(deftest verification-only
  (is (not (contains? config/supported-versions-set version)))
  (is (not (some #{version} (compat/advertised-versions 1))))
  (is (= 1 (compat/choose-version [1 version])))
  (is (thrown? clojure.lang.ExceptionInfo (compat/outgoing-version [version])))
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
