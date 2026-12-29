(ns roughtime-protocol.p384-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.compat :as compat]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.merkle :as merkle]
            [roughtime-protocol.packet :as packet]
            [roughtime-protocol.sig :as sig]
            [roughtime-protocol.sign :as ed]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.tlv :as tlv]
            [roughtime-protocol.util :as u]))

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
