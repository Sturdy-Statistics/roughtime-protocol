(ns roughtime-protocol.response-fields
  "Version-specific checks on decoded fields, before signature and proof verification."
  (:require
   [clojure.string :as str]
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(defn- invalid! [path reason]
  (throw (ex-info (str (str/join "." path) " " reason)
                  {:field (peek path) :path path})))

(defn- required [response path]
  (or (get-in response path) (invalid! path "is missing from the response")))

(defn- require-bytes [response path size]
  (let [value (required response path)]
    (when-not (and (bytes? value) (= size (alength ^bytes value)))
      (invalid! path (str "must contain " size " bytes")))
    value))

(defn version
  "Read the selected version. Only Google uses an implicit version."
  [response]
  (or (get-in response ["SREP" "VER"]) (get response "VER") 0))

(defn- validate-p384-pin [request {:keys [version-no public-key-type]} v]
  ;; A disjoint VER/VERS fallback must never change the pinned signing scheme.
  (let [p384 compat/p384-version
        offers (get request "VER")]
    (when (or (= p384 v) (= p384 version-no) (= "ecdsa-p384" public-key-type)
              (some #{p384} offers))
      (when-not (and (= p384 v version-no) (= "ecdsa-p384" public-key-type)
                     (= [p384] offers))
        (invalid! ["VER"] "must match the P-384 key type, pin and single version offer")))))

(defn- validate-version [request response v]
  (let [outer (get response "VER")
        signed (get-in response ["SREP" "VER"])]
    (cond
      (zero? v)
      (when (or outer signed (contains? request "VER"))
        (invalid! ["VER"] "must identify an IETF version"))

      (not (or (= compat/p384-version v) (contains? config/supported-versions-set v)))
      (invalid! (if signed ["SREP" "VER"] ["VER"]) "is unsupported")

      (compat/typed? v)
      (do
        (when outer (invalid! ["VER"] "belongs only in SREP for this version"))
        (when-not (= 1 (required response ["TYPE"]))
          (invalid! ["TYPE"] "must be 1 in a response"))
        (let [versions (required response ["SREP" "VERS"])
              offered (set (get request "VER"))]
          (when (and (:reserved-zero? (compat/profile v)) (some zero? versions))
            (invalid! ["SREP" "VERS"] "must omit reserved version zero"))
          (when-not (and (<= 1 (count versions) 32)
                         (apply < versions)
                         (some #{v} versions))
            (invalid! ["SREP" "VERS"] "must list 1 to 32 increasing versions including VER"))
          ;; Allow an unoffered fallback only when the two lists have no overlap.
          (when (and (not (contains? offered v)) (some offered versions))
            (invalid! ["SREP" "VER"] "must select a shared version when one is available"))))

      signed
      (invalid! ["SREP" "VER"] "belongs at the top level for this version"))))

(defn- validate-nonce [request response v]
  ;; Google does not require an echo, but some servers supply one.
  (when (or (pos? v) (contains? response "NONC"))
    (let [path (if (= :signed-nonce (:layout (compat/profile v))) ["SREP" "NONC"] ["NONC"])
          nonce (require-bytes response path (compat/required-nonce-length v))]
      (when-not (u/bytes= (get request "NONC") nonce)
        (invalid! path "does not match the request nonce")))))

(defn- validate-proof-fields [response v]
  (let [size (:hash-size (compat/merkle-opts v))
        path (required response ["PATH"])
        index (required response ["INDX"])]
    (require-bytes response ["SREP" "ROOT"] size)
    ;; A zero-length PATH is valid for the single leaf at index zero.
    (when-not (and (bytes? path) (zero? (mod (alength ^bytes path) size))
                   (<= (alength ^bytes path) (* 32 size)))
      (invalid! ["PATH"] (str "must contain at most 32 whole " size "-byte hashes")))
    (let [depth (quot (alength ^bytes path) size)]
      (when-not (and (<= 0 index) (< index (bit-shift-left 1 depth)))
        (invalid! ["INDX"] "is out of range for PATH")))))

(defn validate!
  "Check the wire layout of an exchange and return the version to verify."
  [{:keys [request parsed server-map]}]
  (required parsed ["SREP"])
  (required parsed ["CERT"])
  (required parsed ["CERT" "DELE"])
  ;; The TLV decoder has already checked the widths of scalar fields.
  (required parsed ["CERT" "DELE" "MINT"])
  (required parsed ["CERT" "DELE" "MAXT"])
  (required parsed ["SREP" "MIDP"])
  (let [v (version parsed)
        radius (required parsed ["SREP" "RADI"])]
    (validate-p384-pin request server-map v)
    (validate-version request parsed v)
    (let [{:keys [signature-size public-key-size]} (:scheme (compat/profile v))]
      (require-bytes parsed ["SIG"] signature-size)
      (require-bytes parsed ["CERT" "SIG"] signature-size)
      (require-bytes parsed ["CERT" "DELE" "PUBK"] public-key-size))
    (when (< radius (compat/minimum-radius v))
      (invalid! ["SREP" "RADI"] "is below the minimum for this version"))
    (validate-nonce request parsed v)
    (validate-proof-fields parsed v)
    v))
