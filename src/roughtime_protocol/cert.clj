(ns roughtime-protocol.cert
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.util :as util]
   [roughtime-protocol.tlv :as tlv]
   [roughtime-protocol.endian :as e]
   [roughtime-protocol.p384 :as p384]
   [roughtime-protocol.sign :as ed]
   [roughtime-protocol.sig :as sig]
   [roughtime-protocol.time :as time]
   [taoensso.truss :refer [have]])
  (:import
   (java.security PrivateKey PublicKey)))

(set! *warn-on-reflection* true)

(defn- valid-pubk? [scheme ^bytes pubk]
  (case (:algorithm scheme)
    :ed25519 (and (bytes? pubk) (= (:public-key-size scheme) (alength pubk)))
    :ecdsa-p384 (try (some? (p384/decode-public-key pubk))
                     (catch IllegalArgumentException _ false))))

(defn dele-bytes
  "Build DELE from a wire key and numeric wire timestamps. Defaults to Ed25519."
  (^bytes [pubk mint maxt] (dele-bytes pubk mint maxt {:version 1}))
  (^bytes [^bytes pubk mint maxt {:keys [version]}]
   (when-not (valid-pubk? (:scheme (compat/profile version)) pubk)
     (throw (ex-info "Invalid PUBK for version" {:version version})))
   (when-not (< mint maxt)
     (throw (ex-info "MAXT must be greater than MINT" {:maxt maxt :mint mint})))
   (tlv/encode-rt-message
    {"PUBK" pubk
     "MINT" (time/timestamp-bytes mint)
     "MAXT" (time/timestamp-bytes maxt)})))

(defn cert-bytes
  "Build the CERT TLV message by signing a DELE message."
  ^bytes [^bytes dele ^PrivateKey longterm-prv {:keys [version]}]
  (let [sig (sig/sign-dele dele longterm-prv {:version (have integer? version)})]
    (tlv/encode-rt-message {"DELE" dele
                            "SIG"  sig})))

(defn make-certificate
  "Delegate an online key. Supply :mint-micros and :maxt-micros as Unix
   microseconds for all versions. The legacy :mint-seconds and :maxt-seconds
   options use Unix seconds for IETF and Unix microseconds for Google."
  ^bytes [^PublicKey online-pub ^PrivateKey longterm-prv
          {:keys [mint-micros maxt-micros mint-seconds maxt-seconds version]}]
  (let [v (have integer? version)
        mint (or mint-micros (time/unix->micros v mint-seconds))
        maxt (or maxt-micros (time/unix->micros v maxt-seconds))
        pubk (case (compat/signing-algorithm v)
               :ed25519 (ed/public-key->raw-pub32 online-pub)
               :ecdsa-p384 (p384/encode-public-key online-pub))
        dele (dele-bytes pubk
                         (time/micros->timestamp v mint)
                         (time/micros->timestamp v maxt) {:version v})]
    (cert-bytes dele longterm-prv {:version v})))

(defn- decode-time [version bs]
  (time/timestamp->micros version (e/uint64-le->bigint bs)))

(defn verify-cert?
  "Verify a CERT against a long-term public key.
   Returns :pubk (wire bytes), :mint and :maxt (whole Unix seconds) on success."
  [^bytes cert ^PublicKey longterm-pub {:keys [version]}]
  (let [v    (have integer? version)
        m    (tlv/decode-rt-message cert)
        dele (get m "DELE")
        sig  (get m "SIG")
        scheme (:scheme (compat/profile v))]

    (when (and dele sig (= (:signature-size scheme) (alength ^bytes sig))
               (sig/verify-dele? dele longterm-pub sig {:version v}))
      (let [dm      (tlv/decode-rt-message dele)
            pubk    (get dm "PUBK")
            mint-bs (get dm "MINT")
            maxt-bs (get dm "MAXT")]
        (when (and pubk mint-bs maxt-bs (valid-pubk? scheme pubk))
          {:pubk pubk
           :mint (time/micros->seconds (decode-time v mint-bs))
           :maxt (time/micros->seconds (decode-time v maxt-bs))})))))

(defn check-cert-expiration
  "Return :now and :exp in whole Unix seconds and a readable duration.
   Pass :version for Google and early drafts. Defaults to Unix seconds."
  [^bytes cert & {:keys [version] :or {version 0x80000008}}]
  (let [dm (-> cert tlv/decode-rt-message (get "DELE") tlv/decode-rt-message)
        maxt (decode-time version (get dm "MAXT"))
        now (util/now-micros)]
    {:now (time/micros->seconds now)
     :exp (time/micros->seconds maxt)
     :expires-in (time/format-duration (quot (- maxt now) time/micros-per-second))}))
