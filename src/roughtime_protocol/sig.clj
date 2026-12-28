(ns roughtime-protocol.sig
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.sign :as ed])
  (:import
   (java.security PrivateKey PublicKey)))

(set! *warn-on-reflection* true)

(defn sign-dele
  ^bytes [^bytes dele-bytes ^PrivateKey longterm-prv {:keys [version]}]
  (ed/sign-with-context (:dele (compat/signature-contexts version)) dele-bytes longterm-prv))

(defn sign-srep
  "Sign SREP for the selected version. The two-argument form retains the draft context."
  (^bytes [srep-bytes online-prv]
   (ed/sign-with-context config/ctx-srep srep-bytes online-prv))
  (^bytes [^bytes srep-bytes ^PrivateKey online-prv {:keys [version]}]
   (ed/sign-with-context (:srep (compat/signature-contexts version)) srep-bytes online-prv)))

(defn verify-srep?
  "Verify SREP in exactly one context. The three-argument form retains the draft context."
  ([srep-bytes online-pub signature]
   (ed/verify-with-context config/ctx-srep srep-bytes online-pub signature))
  ([^bytes srep-bytes ^PublicKey online-pub ^bytes signature {:keys [version]}]
   (ed/verify-with-context (:srep (compat/signature-contexts version))
                           srep-bytes online-pub signature)))

(defn verify-dele?
  "Verify a DELE signature with the long-term public key."
  [^bytes dele-bytes ^PublicKey lt-pub ^bytes signature & {:keys [version]}]
  (ed/verify-with-context (:dele (compat/signature-contexts version))
                          dele-bytes lt-pub signature))
