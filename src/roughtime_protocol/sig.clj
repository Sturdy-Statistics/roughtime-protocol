(ns roughtime-protocol.sig
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.p384 :as p384]
   [roughtime-protocol.sign :as ed])
  (:import
   (java.security PrivateKey PublicKey)))

(set! *warn-on-reflection* true)

(defn- signing-context [version tag]
  (when-not (= :ed25519 (get-in (compat/profile version) [:scheme :algorithm]))
    (throw (ex-info "Signing is unsupported for this version" {:version version})))
  (tag (compat/signature-contexts version)))

(defn- verify [version tag data key signature]
  (let [context (tag (compat/signature-contexts version))]
    (case (get-in (compat/profile version) [:scheme :algorithm])
      :ed25519 (ed/verify-with-context context data key signature)
      :ecdsa-p384 (p384/verify-with-context context data key signature))))

(defn sign-dele
  ^bytes [^bytes dele-bytes ^PrivateKey longterm-prv {:keys [version]}]
  (ed/sign-with-context (signing-context version :dele) dele-bytes longterm-prv))

(defn sign-srep
  "Sign SREP for the selected version. The two-argument form retains the draft context."
  (^bytes [srep-bytes online-prv]
   (ed/sign-with-context config/ctx-srep srep-bytes online-prv))
  (^bytes [^bytes srep-bytes ^PrivateKey online-prv {:keys [version]}]
   (ed/sign-with-context (signing-context version :srep) srep-bytes online-prv)))

(defn verify-srep?
  "Verify SREP in exactly one context. The three-argument form retains the draft context."
  ([srep-bytes online-pub signature]
   (ed/verify-with-context config/ctx-srep srep-bytes online-pub signature))
  ([^bytes srep-bytes ^PublicKey online-pub ^bytes signature {:keys [version]}]
   (verify version :srep srep-bytes online-pub signature)))

(defn verify-dele?
  "Verify a DELE signature with the long-term public key."
  [^bytes dele-bytes ^PublicKey lt-pub ^bytes signature & {:keys [version]}]
  (verify version :dele dele-bytes lt-pub signature))
