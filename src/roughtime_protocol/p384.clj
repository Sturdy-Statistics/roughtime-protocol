(ns roughtime-protocol.p384
  "Verification for Roughenough's experimental ECDSA P-384 wire format."
  (:require [roughtime-protocol.sign] ; registers the BC provider
            [roughtime-protocol.util :as u])
  (:import (java.security KeyFactory PublicKey Signature)
           (org.bouncycastle.jce ECNamedCurveTable)
           (org.bouncycastle.jce.interfaces ECPublicKey)
           (org.bouncycastle.jce.spec ECParameterSpec ECPublicKeySpec)))

(set! *warn-on-reflection* true)

(def ^:private ^ECParameterSpec params (ECNamedCurveTable/getParameterSpec "secp384r1"))
(def ^:private ^BigInteger order (.getN params))
(def ^:private ^BigInteger half-order (.shiftRight order 1))

(defn decode-public-key
  "Decode a padded SEC1 compressed point. BC checks the coordinate and curve."
  ^PublicKey [^bytes raw]
  (when-not (and (bytes? raw) (= 52 (alength raw)) (#{2 3} (aget raw 0))
                 (= 0 (aget raw 49) (aget raw 50) (aget raw 51)))
    (throw (IllegalArgumentException. "Expected a padded, compressed P-384 public key")))
  (let [point (.decodePoint (.getCurve params) (u/slice raw 0 49))]
    (.generatePublic (KeyFactory/getInstance "EC" "BC") (ECPublicKeySpec. point params))))

(defn- canonical-signature? [^bytes signature]
  ;; PLAIN-ECDSA expects r || s but does not enforce the protocol's low-S rule.
  (and (bytes? signature) (= 96 (alength signature))
       (let [r (BigInteger. 1 signature 0 48)
             s (BigInteger. 1 signature 48 48)]
         (and (< 0 r order) (< 0 s) (<= s half-order)))))

(defn verify-with-context
  "Verify the fixed-width signature over the context and original tag value."
  [^bytes context ^bytes data ^PublicKey key ^bytes signature]
  (and (instance? ECPublicKey key)
       (= params (.getParameters ^ECPublicKey key))
       (canonical-signature? signature)
       (let [verifier (Signature/getInstance "SHA384withPLAIN-ECDSA" "BC")]
         (.initVerify verifier key)
         (.update verifier context)
         (.update verifier data)
         (.verify verifier signature))))
