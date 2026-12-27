(ns roughtime-protocol.srep
  (:require
   [roughtime-protocol.compat :as compat]
   [roughtime-protocol.config :as config]
   [roughtime-protocol.util   :refer [now-micros]]
   [roughtime-protocol.time   :as time]
   [roughtime-protocol.tlv    :as tlv]
   [roughtime-protocol.endian :as e]
   [taoensso.truss :refer [have]]))

(set! *warn-on-reflection* true)

(defn radi-seconds
  "Default estimate of the server's accuracy in seconds."
  []
  10)

(defn- radius-bytes
  ^bytes [{:keys [version] :as opts}]
  (let [radi (if (contains? opts :radi)
               (:radi opts)
               (time/seconds->radius version (radi-seconds)))
        minimum (max 1 (compat/minimum-radius version))]
    (when-not (and (integer? radi) (<= minimum radi 0xffffffff))
      (throw (ex-info (str "RADI must be a uint32 of at least " minimum)
                      {:version version :radi radi})))
    (e/long->uint32-le radi)))

;;; Google protocol and IETF v0

;; |--SREP
;; |  |-- ROOT
;; |  |-- MIDP
;; |  |-- RADI

(defn- build-google-response
  [{:keys [^bytes root
           ^bytes midp-bytes
           ^bytes radi-bytes]}]
  (tlv/encode-rt-message
   {"ROOT" (have some? root)
    "MIDP" (have some? midp-bytes)
    "RADI" (have some? radi-bytes)}))

;; IETF protocol, versions 1 & 2

;; |--SREP
;; |  |-- ROOT
;; |  |-- MIDP
;; |  |-- RADI
;; |  |-- NONC

(defn- build-ietf-pre-v3-response
  [{:keys [^bytes root
           ^bytes midp-bytes
           ^bytes radi-bytes
           ^bytes nonce]}]
  (tlv/encode-rt-message
   {"ROOT" (have some? root)
    "MIDP" (have some? midp-bytes)
    "RADI" (have some? radi-bytes)
    "NONC" (have some? nonce)}))

;; IETF protocol, versions 3-11

;; |--SREP
;; |  |--RADI
;; |  |--MIDP
;; |  |--ROOT

;;; note not identical to Google: google ROOT is 64 bytes; here 32
(defn- build-ietf-pre-v12-response
  [{:keys [^bytes root
           ^bytes midp-bytes
           ^bytes radi-bytes]}]
  (tlv/encode-rt-message
   {"ROOT" (have some? root)
    "MIDP" (have some? midp-bytes)
    "RADI" (have some? radi-bytes)}))

;; IETF protocol, versions 12-15

;; |--SREP
;; |  |--VER
;; |  |--RADI
;; |  |--MIDP
;; |  |--VERS
;; |  |--ROOT

(defn- build-current-ietf-response
  [{:keys [^bytes root
           ^bytes midp-bytes
           ^bytes radi-bytes
           ^bytes ver-bytes
           ^bytes vers-bytes]}]
  (tlv/encode-rt-message
   {"VER"  (have some? ver-bytes)
    "RADI" (have some? radi-bytes)
    "MIDP" (have some? midp-bytes)
    "VERS" (have some? vers-bytes)
    "ROOT" (have some? root)}))


(defn srep-bytes
  "Build SREP nested TLV per §5.2.5.

  Args:
    - root: 64-byte Google or 32-byte IETF Merkle root
    - options:
        :version        - uint32 protocol version
        :midp           - Unix seconds for IETF, Unix microseconds for Google
                          (defaults to the current time)
        :validity-micros - optional [start end) signing window in Unix microseconds
        :radi           - optional positive uint32 in wire units (microseconds
                          for Google and drafts 00–07, seconds from draft 08).
                          The default represents ten seconds in all versions."
  ^bytes
  [^bytes root {:keys [version midp validity-micros ^bytes nonce] :as opts}]

  (when-not (some #{(have some? version)} config/supported-versions)
    (throw (ex-info "VER must be included in VERS"
                    {:VER version :VERS config/supported-versions})))

  (let [us (if (some? midp) (time/unix->micros version midp) (now-micros))
        ;; Use the same clock sample as MIDP, even after a long Merkle build.
        _ (when-some [[start end] validity-micros]
            (when-not (and (<= start us) (< us end))
              (throw (ex-info "Midpoint outside the signing window"
                              {:reason ::outside-signing-window
                               :midpoint-micros us :validity-micros validity-micros}))))
        args {:radi-bytes (radius-bytes opts)
              :midp-bytes (time/timestamp-bytes (time/micros->timestamp version us))
              :root (have bytes? root)}]

    (cond
      ;; Google Protocol
      (= version 0x00)
      (build-google-response args)

      ;; IETF (v1-v2)
      (<= 0x80000001 version 0x80000002)
      (build-ietf-pre-v3-response (assoc args
                                         :nonce (have bytes? nonce)))

      ;; IETF (v3-v11)
      (<= 0x80000003 version 0x8000000b)
      (build-ietf-pre-v12-response args)


      ;; Modern IETF (v3+)
      (<= 0x8000000c version)
      (build-current-ietf-response
       (assoc args
              :ver-bytes  (e/long->uint32-le version)
              :vers-bytes (e/u32-list->bytes config/supported-versions)))

      :else
      (throw (ex-info "Unsupported protocol version for response" {:version version})))))
