(ns roughtime-protocol.compat
  "Wire properties are independent of the numeric order of version IDs."
  (:require [roughtime-protocol.config :as config]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(def ed25519 {:algorithm :ed25519 :public-key-size 32 :signature-size 64})
(def p384-version 0x80000384)
(def p384 {:algorithm :ecdsa-p384 :public-key-size 52 :signature-size 96})

;; The layout describes the location of VER and NONC in the reply. The
;; delegation depends on the timestamp encoding and signing context.
(def ^:private profiles
  (let [merkle {:hash-size 32 :digest :sha-512 :tree-order :natural}
        early {:layout :signed-nonce :timestamp :mjd :nonce-size 64
               :padding "PAD" :srv? false :offers :any :minimum-radius 0
               :merkle merkle :leaf :nonce :scheme ed25519 :contexts :legacy}
        outer (assoc early :layout :outer-ver)
        short-nonce (assoc outer :nonce-size 32)
        unix (assoc short-nonce :timestamp :unix-seconds :padding "ZZZZ")
        addressed (assoc unix :srv? true :offers :distinct :minimum-radius 3)
        typed (assoc addressed :layout :typed :offers :sorted :minimum-radius 1
                     :leaf :packet :contexts :draft)
        rfc (assoc typed :contexts :rfc :reserved-zero? true)]
    {0 (assoc early :layout :google :timestamp :unix-micros :padding :google
              :merkle (assoc merkle :hash-size 64))
     1 rfc
     ;; This version uses its own signing identity.
     p384-version (assoc rfc :scheme p384 :contexts :p384)
     0x80000001 early
     0x80000002 (assoc-in early [:merkle :digest] :sha-512-256)
     0x80000003 outer
     0x80000004 outer
     0x80000005 short-nonce  ; historical properties only, disabled
     0x80000006 short-nonce
     0x80000007 (assoc-in short-nonce [:merkle :digest] :sha-512-256) ; disabled
     0x80000008 unix
     0x80000009 unix
     0x8000000a addressed
     0x8000000b addressed
     ;; Drafts 12–19 share this ID. Only the typed form (14–19) is supported.
     0x8000000c typed}))

(defn profile [version]
  (or (get profiles version)
      (throw (ex-info "Unknown VER tag" {:version version}))))

(defn client-version?
  "True for enabled Ed25519 versions and experimental P-384."
  [v]
  (or (= p384-version v) (contains? config/supported-versions-set v)))

(defn signing-algorithm [version] (get-in (profile version) [:scheme :algorithm]))
(defn typed? [version] (= :typed (:layout (profile version))))
(defn supports-srv? [version] (:srv? (profile version)))
(defn required-nonce-length [version] (:nonce-size (profile version)))
(defn minimum-radius [version] (:minimum-radius (profile version)))
(defn merkle-opts [version] (:merkle (profile version)))

(defn merkle-leaf-data [version nonce request-bytes]
  (case (:leaf (profile version))
    :nonce nonce
    :packet request-bytes))

(defn pad-tag [version]
  (let [padding (:padding (profile (or version 0)))]
    (if (= :google padding)
      (byte-array [(byte \P) (byte \A) (byte \D) (unchecked-byte 0xff)])
      padding)))

(defn signature-contexts [version]
  (or (get config/signature-contexts (:contexts (profile version)))
      (throw (ex-info "No signature contexts for this version" {:version version}))))

(defn advertised-versions
  "Advertise only versions served by this identity. RFC v1 reserves zero."
  [version]
  (cond
    (= p384-version version) [p384-version]
    (:reserved-zero? (profile version)) (filterv pos? config/supported-versions)
    :else config/supported-versions))

(defn- choose-ed25519-version
  [client-vers]
  (if (seq client-vers)
    (let [offered (set client-vers)]
      (or (some #(when (and (contains? offered %)
                            (contains? config/supported-versions-set %)) %)
                config/version-preference)
          (when (contains? config/supported-versions-set config/fallback-version)
            config/fallback-version)
          (throw (ex-info "No enabled version for this request" {:VER client-vers}))))
    (if (contains? config/supported-versions-set 0)
      0
      (throw (ex-info "Google requests are disabled" {})))))

(defn validate-nonce [ver ^bytes nonce]
  (when (nil? nonce)
    (throw (ex-info "Missing NONC" {})))
  (let [len (alength nonce)
        req (required-nonce-length ver)]
    (when-not (= len req)
      (throw (ex-info "NONC has incorrect length"
                      {:nonce-length len
                       :version (u/long->hex ver)
                       :required-length req}))))
  :ok)

(defn validate-type
  "Typed requests require TYPE=0, including the shared draft ID."
  [ver ^bytes tp]
  (let [value (when tp (e/uint32-le->long tp))]
    (when (and (typed? ver) (not= value 0))
      (throw (ex-info "TYPE must be 0 in a request" {:TYPE value}))))
  :ok)

(defn choose-version
  "Ed25519 prefers v1, then the latest enabled draft, with a typed draft
   fallback. A missing VER denotes Google. P-384 must be offered explicitly."
  ([offers] (choose-ed25519-version offers))
  ([offers algorithm]
   (case algorithm
     :ed25519 (choose-ed25519-version offers)
     :ecdsa-p384 (or (some #{p384-version} offers)
                     (throw (ex-info "P-384 was not offered" {:VER offers}))))))

(defn- checked-version
  "Apply the selected version's VER rules to the entire list, including unknown IDs."
  [offers algorithm]
  (when (empty? offers)
    (throw (ex-info "VER must contain at least one uint32 entry" {})))
  (let [chosen (choose-version offers algorithm)]
    (when (zero? chosen)
      (throw (ex-info "VER cannot select Google" {:VER offers})))
    (case (:offers (profile chosen))
      :any nil
      :distinct
      (when-not (apply distinct? offers)
        (throw (ex-info "VER must not contain duplicate versions" {:VER offers})))
      :sorted
      (do
        (when (> (count offers) 32)
          (throw (ex-info "VER must contain 1..32 uint32 entries"
                          {:vers offers :count (count offers)})))
        (when-not (apply < offers)
          (throw (ex-info "VER must be strictly ascending (no duplicates)" {:VER offers})))))
    chosen))

(defn validate-and-return-vers
  "Decode VER for one server identity. Only the Ed25519 server supports fallback."
  ([vrs] (validate-and-return-vers vrs :ed25519))
  ([^bytes vrs algorithm]
   (if (nil? vrs)
     {:client-vers [0] :chosen-ver (choose-version nil algorithm)}
     (let [offers (e/bytes->u32-list vrs)]
       {:client-vers offers :chosen-ver (checked-version offers algorithm)}))))

(defn outgoing-version
  "Choose a request format that can carry every known offer (RFC 10049 §5.1.1)."
  [offers]
  (cond
    (or (nil? offers) (= [0] offers))
    (choose-version nil)

    ;; Check before encoding, which narrows each value to 32 bits.
    (not (and (sequential? offers)
              (every? #(and (integer? %) (<= 1 % 0xffffffff)) offers)))
    (throw (ex-info "VER must list positive uint32 IDs. Use [0] alone for Google."
                    {:VER offers}))

    ;; A client pins one signing scheme per request.
    (= [p384-version] offers) p384-version

    (some #{p384-version} offers)
    (throw (ex-info "P-384 must be the only offered version" {:VER offers}))

    :else
    (let [chosen (checked-version offers :ed25519)
          size (required-nonce-length chosen)]
      ;; The server's fallback does not count as a version offered by the client.
      (when-not (some #{chosen} offers)
        (throw (ex-info "VER must include a supported version" {:VER offers})))
      (doseq [known (keep profiles offers)]
        (when-not (= size (:nonce-size known))
          (throw (ex-info "VER cannot mix versions requiring different NONC lengths"
                          {:VER offers}))))
      chosen)))
