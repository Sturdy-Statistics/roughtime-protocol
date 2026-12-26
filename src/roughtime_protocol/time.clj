(ns roughtime-protocol.time
  (:require
   [clojure.string :as string]
   [roughtime-protocol.endian :as e])
  (:import
   (java.lang Math)))

(set! *warn-on-reflection* true)

;; Nominal civil durations:
(def SECS-PER-SEC     1)
(def SECS-PER-MIN    60)
(def SECS-PER-HOUR   (* 60 SECS-PER-MIN))
(def SECS-PER-DAY    (* 24 SECS-PER-HOUR))

;; Wire timestamps. Use Unix microseconds for arithmetic and comparisons.
(def micros-per-second 1000000)
(def ^:private micros-per-day (* SECS-PER-DAY micros-per-second))
(def ^:private mjd-epoch 40587) ; 1970-01-01 UTC
(def ^:private mjd-day-unit (bit-shift-left 1 40))

(defn timestamp-format [version]
  (cond
    (zero? version) :unix-micros
    (<= 0x80000000 version 0x80000007) :mjd
    :else :unix-seconds))

(defn- radius-unit-micros [version]
  (if (= :unix-seconds (timestamp-format version)) micros-per-second 1))

(defn seconds->radius
  "Convert a whole-second radius to the version's RADI units."
  [version seconds]
  (*' seconds (quot micros-per-second (radius-unit-micros version))))

(defn radius->micros
  "Return the duration of a wire RADI in microseconds."
  [version radi]
  (* radi (radius-unit-micros version)))

(defn unix->micros
  "Explicit builder inputs historically use Unix microseconds for Google
   and Unix seconds for IETF versions."
  [version value]
  (if (zero? version) value (*' value micros-per-second)))

(defn micros->seconds
  "Whole Unix seconds, rounding down even before the epoch."
  [us]
  (quot (-' us (mod us micros-per-second)) micros-per-second))

(defn micros->timestamp
  "Encode Unix microseconds as a numeric MIDP, MINT or MAXT."
  [version us]
  (case (timestamp-format version)
    :unix-micros us
    :unix-seconds (micros->seconds us)
    :mjd (let [within-day (mod us micros-per-day)
               day (+ mjd-epoch (quot (-' us within-day) micros-per-day))]
           (+' (*' day mjd-day-unit) within-day))))

(defn timestamp-bytes
  "Serialize an unsigned timestamp, including MJD days with the high bit set."
  ^bytes [timestamp]
  (when-not (and (integer? timestamp) (<= 0 timestamp 0xffffffffffffffff))
    (throw (ex-info "Timestamp outside uint64 range" {:timestamp timestamp})))
  (e/long->uint64-le (unchecked-long timestamp)))

(defn timestamp->micros
  "Decode a numeric wire timestamp to Unix microseconds. The JVM clock uses
   nominal 86400-second days. Reject unrepresentable times, including an
   explicit 23:59:60, instead of treating them as the following midnight."
  [version timestamp]
  (case (timestamp-format version)
    :unix-micros timestamp
    :unix-seconds (*' timestamp micros-per-second)
    :mjd (let [day (quot timestamp mjd-day-unit)
               within-day (rem timestamp mjd-day-unit)]
           (when-not (< within-day micros-per-day)
             (throw (ex-info "Unsupported MJD time of day" {:timestamp timestamp})))
           (+ (* (- day mjd-epoch) micros-per-day) within-day))))

;; Use Gregorian mean year (365.2425 d) so month = year/12.
(def SECS-PER-YEAR  (long (Math/round ^double (* 365.2425 SECS-PER-DAY))))
(def SECS-PER-MONTH (quot SECS-PER-YEAR 12))
(def SECS-PER-CENTURY (* 100 SECS-PER-YEAR))
(def SECS-PER-MILLENNIUM (* 1000 SECS-PER-YEAR))

(def ^:private units
  ;; largest → smallest
  ;;  - millennia: "ka" (kilo-annum)
  ;;  - centuries: "c"
  ;;  - years:     "y"
  ;;  - months:    "mo"
  ;;  - days:      "d"
  ;;  - hours:     "h"
  ;;  - minutes:   "m"
  ;;  - seconds:   "s"
  [[SECS-PER-MILLENNIUM "ka"]
   [SECS-PER-CENTURY    "c"]
   [SECS-PER-YEAR       "y"]
   [SECS-PER-MONTH      "mo"]
   [SECS-PER-DAY        "d"]
   [SECS-PER-HOUR       "h"]
   [SECS-PER-MIN        "m"]
   [SECS-PER-SEC        "s"]])

(defn format-duration
  "Compact human duration. Examples:
   \"2d 3h\", \"3h 5m\", \"5m\", \"45s\", \"3y 2mo\", \"1c 4y\", \"12ka 3c\".
   Uses nominal Gregorian averages (365.2425d/yr; month = year/12)."
  ^String [secs0]
  (if (> secs0 Long/MAX_VALUE)
    "∞"
    (let [neg? (neg? secs0)
          ;; avoid Math/abs overflow for Long/MIN_VALUE
          secs (if neg? (unchecked-negate secs0) secs0)]
      (if (zero? secs)
        "0s"
        (let [parts
              (loop [s secs
                     [[unit lbl] & more] units
                     acc []]
                (if unit
                  (let [q (quot s unit)]
                    (if (pos? q)
                      ;; take at most two parts for compactness
                      (let [acc' (conj acc (str q lbl))
                            s'   (mod s unit)]
                        (if (>= (count acc') 2)
                          acc'
                          (recur s' more acc')))
                      (recur s more acc)))
                  acc))]
          (str (when neg? "-") (string/join " " (if (seq parts) parts ["0s"]))))))))
