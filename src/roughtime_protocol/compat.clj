(ns roughtime-protocol.compat
  "Wire properties are independent of the numeric order of version IDs."
  (:require [roughtime-protocol.config :as config]
            [roughtime-protocol.endian :as e]
            [roughtime-protocol.util :as u]))

(set! *warn-on-reflection* true)

(def ed25519 {:algorithm :ed25519 :public-key-size 32 :signature-size 64})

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
                     :leaf :packet :contexts :draft)]
    {0 (assoc early :layout :google :timestamp :unix-micros :padding :google
              :merkle (assoc merkle :hash-size 64))
     1 (assoc typed :contexts :rfc :reserved-zero? true)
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
  (get config/signature-contexts (:contexts (profile version))))

(defn advertised-versions
  "RFC v1 reserves zero. Preserve the existing draft advertisement."
  [version]
  (if (:reserved-zero? (profile version))
    (filterv pos? config/supported-versions)
    config/supported-versions))

(defn choose-version
  "Prefer v1, then the latest enabled draft. Retain the typed draft fallback
   for disjoint offers. A missing VER denotes Google."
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

(defn validate-and-return-vers
  "Return the full offer and selected version. Validate the complete list,
   including unknown entries, using the selected version's rules."
  [^bytes vrs]
  (if (nil? vrs)
    {:client-vers [0] :chosen-ver (choose-version nil)}
    (let [offers (e/bytes->u32-list vrs)
          chosen (choose-version offers)]
      (when (empty? offers)
        (throw (ex-info "VER must contain at least one uint32 entry" {})))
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
      {:client-vers offers :chosen-ver chosen})))
