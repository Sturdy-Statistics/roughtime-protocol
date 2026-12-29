(ns roughtime-protocol.p384
  "Signing and verification for Roughenough's experimental ECDSA P-384 wire format."
  (:require [roughtime-protocol.sign] ; registers the BC provider
            [roughtime-protocol.util :as u])
  (:import (java.security KeyFactory KeyPair KeyPairGenerator PrivateKey PublicKey Signature)
           (java.security.spec ECGenParameterSpec InvalidKeySpecException PKCS8EncodedKeySpec)
           (java.util Arrays)
           (org.bouncycastle.crypto.signers PlainDSAEncoding StandardDSAEncoding)
           (org.bouncycastle.jce ECNamedCurveTable)
           (org.bouncycastle.jce.interfaces ECPrivateKey ECPublicKey)
           (org.bouncycastle.jce.spec ECParameterSpec ECPublicKeySpec)))

(set! *warn-on-reflection* true)

(def ^:private ^ECParameterSpec params (ECNamedCurveTable/getParameterSpec "secp384r1"))
(def ^:private ^BigInteger order (.getN params))
(def ^:private ^BigInteger half-order (.shiftRight order 1))

(defn gen-key-pair ^KeyPair []
  (let [generator (KeyPairGenerator/getInstance "EC" "BC")]
    (.initialize generator (ECGenParameterSpec. "secp384r1"))
    (.generateKeyPair generator)))

(defn- require-signing-key [key]
  (when-not (and (instance? ECPrivateKey key)
                 (= params (.getParameters ^ECPrivateKey key)))
    (throw (ex-info "Expected a Bouncy Castle P-384 signing key" {})))
  key)

(defn pkcs8->private-key
  "Load only a P-384 PKCS#8 private key with Bouncy Castle."
  ^PrivateKey [^bytes encoded]
  (try
    (require-signing-key
     (.generatePrivate (KeyFactory/getInstance "EC" "BC") (PKCS8EncodedKeySpec. encoded)))
    (catch InvalidKeySpecException _
      (throw (ex-info "Invalid P-384 PKCS#8 private key" {})))))

(defn- public-key? [key]
  (and (instance? ECPublicKey key) (= params (.getParameters ^ECPublicKey key))))

(defn encode-public-key
  "Return the compressed SEC1 point followed by three zero bytes."
  ^bytes [^PublicKey key]
  (when-not (public-key? key)
    (throw (ex-info "Expected a Bouncy Castle P-384 public key" {})))
  (Arrays/copyOf (.getEncoded (.getQ ^ECPublicKey key) true) 52))

(defn decode-public-key
  "Decode a padded SEC1 compressed point. BC checks the coordinate and curve."
  ^PublicKey [^bytes raw]
  (when-not (and (bytes? raw) (= 52 (alength raw)) (#{2 3} (aget raw 0))
                 (= 0 (aget raw 49) (aget raw 50) (aget raw 51)))
    (throw (IllegalArgumentException. "Expected a padded, compressed P-384 public key")))
  (let [point (.decodePoint (.getCurve params) (u/slice raw 0 49))]
    (.generatePublic (KeyFactory/getInstance "EC" "BC") (ECPublicKeySpec. point params))))

(defn sign-with-context
  "Sign the context and tag with RFC 6979 ECDSA. Emit fixed-width r || s."
  ^bytes [^bytes context ^bytes data ^PrivateKey key]
  (require-signing-key key)
  ;; BC's deterministic signer returns DER. Convert to the wire format
  ;; after normalizing S as required by sections 5.2–5.5 of the proposal.
  (let [signer (Signature/getInstance "SHA384withDetECDSA" "BC")]
    (.initSign signer key)
    (.update signer context)
    (.update signer data)
    (let [[r s] (.decode StandardDSAEncoding/INSTANCE order (.sign signer))
          low-s (if (> s half-order) (.subtract order s) s)]
      (.encode PlainDSAEncoding/INSTANCE order r low-s))))

(defn- canonical-signature? [^bytes signature]
  ;; PLAIN-ECDSA expects r || s but does not enforce the protocol's low-S rule.
  (and (bytes? signature) (= 96 (alength signature))
       (let [r (BigInteger. 1 signature 0 48)
             s (BigInteger. 1 signature 48 48)]
         (and (< 0 r order) (< 0 s) (<= s half-order)))))

(defn verify-with-context
  "Verify the fixed-width signature over the context and original tag value."
  [^bytes context ^bytes data ^PublicKey key ^bytes signature]
  (and (public-key? key)
       (canonical-signature? signature)
       (let [verifier (Signature/getInstance "SHA384withPLAIN-ECDSA" "BC")]
         (.initVerify verifier key)
         (.update verifier context)
         (.update verifier data)
         (.verify verifier signature))))
