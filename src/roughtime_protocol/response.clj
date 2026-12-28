(ns roughtime-protocol.response
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.endian :as e]
   [roughtime-protocol.merkle :as merkle]
   [roughtime-protocol.tlv    :as tlv]
   [roughtime-protocol.srep   :as srep]
   [roughtime-protocol.sig    :as sig]
   [roughtime-protocol.packet :as packet]
   [taoensso.truss :refer [have]])
  (:import
   (java.security PrivateKey)))

(set! *warn-on-reflection* true)

(def RESPONSE-TYPE
  "TYPE value for responses."
  (e/long->uint32-le 1))

;;; Google protocol and IETF v0

;; |--SREP
;; |  |-- ROOT
;; |  |-- MIDP
;; |  |-- RADI
;; |--SIG
;; |--INDX
;; |--PATH
;; |--CERT
;; |  |--SIG
;; |  |--DELE
;; |  |  |--MINT
;; |  |  |--MAXT
;; |  |  |--PUBK

(defn- build-google-response
  [{:keys [^bytes srep-bytes
           ^bytes signature
           ^bytes cert-bytes
           ^Integer index
           ^bytes path]}]
  ;; Google protocol returns a bare TLV message
  (tlv/encode-rt-message
   {"SREP" (have some? srep-bytes)
    "SIG"  (have some? signature)
    "INDX" (e/long->uint32-le (have integer? index))
    "PATH" (have some? path)
    "CERT" (have some? cert-bytes)}))

;; IETF protocol, versions 1 & 2

;; |--SREP
;; |  |-- ROOT
;; |  |-- MIDP
;; |  |-- RADI
;; |  |-- NONC
;; |--SIG
;; |--VER
;; |--INDX
;; |--PATH
;; |--CERT
;; |  |--SIG
;; |  |--DELE
;; |  |  |--MINT
;; |  |  |--MAXT
;; |  |  |--PUBK

(defn- build-ietf-pre-v3-response
  [{:keys [^bytes srep-bytes
           ^Integer ver
           ^bytes signature
           ^bytes cert-bytes
           ^Integer index
           ^bytes path]}]
  (packet/encode-packet
   (tlv/encode-rt-message
    {"SREP" (have some? srep-bytes)
     "SIG"  (have some? signature)
     "VER"  (e/long->uint32-le (have integer? ver))
     "CERT" (have some? cert-bytes)
     "INDX" (e/long->uint32-le (have integer? index))
     "PATH" (have some? path)})))

;; IETF protocol, versions 3-11

;; |--SIG
;; |--NONC
;; |--TYPE
;; |--PATH
;; |--VER
;; |--SREP
;; |  |--RADI
;; |  |--MIDP
;; |  |--ROOT
;; |--CERT
;; |  |--DELE
;; |  |  |--MINT
;; |  |  |--MAXT
;; |  |  |--PUBK
;; |  |--SIG
;; |--INDX

(defn- build-ietf-pre-v12-response
  [{:keys [^bytes srep-bytes
           ^bytes nonce
           ^bytes signature
           ^bytes cert-bytes
           ^Integer index
           ^bytes path
           ^Integer ver]}]
  (packet/encode-packet
   (tlv/encode-rt-message
    {"SIG"  (have some? signature)
     "NONC" (have some? nonce)
     "TYPE" (have some? RESPONSE-TYPE)
     "PATH" (have some? path)
     "VER"  (e/long->uint32-le (have integer? ver))
     "SREP" (have some? srep-bytes)
     "CERT" (have some? cert-bytes)
     "INDX" (e/long->uint32-le (have integer? index))})))

;; Typed drafts 14–19 and RFC v1

;; |--SIG
;; |--NONC
;; |--TYPE
;; |--PATH
;; |--SREP
;; |  |--VER
;; |  |--RADI
;; |  |--MIDP
;; |  |--VERS
;; |  |--ROOT
;; |--CERT
;; |  |--DELE
;; |  |  |--MINT
;; |  |  |--MAXT
;; |  |  |--PUBK
;; |  |--SIG
;; |--INDX

(defn- build-current-ietf-response
  [{:keys [^bytes srep-bytes
           ^bytes nonce
           ^bytes signature
           ^bytes cert-bytes
           ^Integer index
           ^bytes path]}]
  (packet/encode-packet
   (tlv/encode-rt-message
    {"SIG"  (have some? signature)
     "NONC" (have some? nonce)
     "TYPE" (have some? RESPONSE-TYPE)
     "PATH" (have some? path)
     "SREP" (have some? srep-bytes)
     "CERT" (have some? cert-bytes)
     "INDX" (e/long->uint32-le (have integer? index))})))

;;; Main Entry Point

(defn response-bytes
  "Build a response for the negotiated version. If SREP is omitted, compute
   its root from the request and proof (defaulting to a single leaf)."
  ^bytes
  [{:keys [^bytes request-packet
           ^Integer chosen-version
           ^bytes nonce
           ^bytes srep-bytes
           ^PrivateKey online-prv
           validity-micros
           ^bytes cert-bytes
           ^Integer index
           ^bytes path
           ^bytes signature]
    :or   {index 0
           chosen-version config/fiducial-version
           path (byte-array 0)}}]
  (let [srep-bytes (or srep-bytes
                       (let [leaf (compat/merkle-leaf-data chosen-version nonce request-packet)
                             root (merkle/reconstruct-root
                                   {:leaf-data leaf :index index :path-bytes path}
                                   (compat/merkle-opts chosen-version))]
                         (srep/srep-bytes root {:version chosen-version :nonce nonce
                                                :validity-micros validity-micros})))
        signature  (or signature
                       (sig/sign-srep srep-bytes online-prv {:version chosen-version}))
        common-args {:srep-bytes srep-bytes
                     :signature signature
                     :cert-bytes cert-bytes
                     :index index
                     :path path}]
    (case (:layout (compat/profile chosen-version))
      :google (build-google-response common-args)
      :signed-nonce (build-ietf-pre-v3-response (assoc common-args :ver chosen-version))
      :outer-ver (build-ietf-pre-v12-response (assoc common-args :ver chosen-version :nonce nonce))
      :typed (build-current-ietf-response (assoc common-args :nonce nonce)))))
