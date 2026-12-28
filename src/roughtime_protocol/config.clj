(ns roughtime-protocol.config)

(set! *warn-on-reflection* true)

;; Keep the existing draft defaults for callers without an explicit offer.
;; Preference among offered versions is independent of these defaults.
(def fiducial-version 0x8000000c)
(def default-request-versions [0x8000000c])
(def fallback-version 0x8000000c)

(def packet-header-size 12) ; IETF magic and uint32 message length
(def min-request-packet-size 1024) ; Google has no header
(def min-msg-size (- min-request-packet-size packet-header-size))
(def max-msg-size 2048)

(def version-preference
  "Enabled IDs in selection order for the Ed25519 identity. Zero denotes
   bare Google messages. Drafts 05 and 07 remain disabled."
  [1 0x8000000c 0x8000000b 0x8000000a 0x80000009 0x80000008
   0x80000006 0x80000004 0x80000003 0x80000002 0x80000001 0])

(def supported-versions (vec (sort version-preference)))
(def supported-versions-set (set supported-versions))

(when-not (and (<= 1 (count supported-versions) 32)
               (apply < supported-versions))
  (throw (ex-info "Expected 1..32 distinct versions" {:versions supported-versions})))

;; All signature contexts include the terminating NUL. Keep the original
;; public names for callers using the Google and draft contexts.
(def ctx-dele
  (.getBytes "RoughTime v1 delegation signature\0" "US-ASCII"))
(def ctx-dele-google
  (.getBytes "RoughTime v1 delegation signature--\0" "US-ASCII"))
(def ctx-srep
  (.getBytes "RoughTime v1 response signature\0" "US-ASCII"))

(def signature-contexts
  {:legacy {:dele ctx-dele-google :srep ctx-srep}
   :draft  {:dele ctx-dele :srep ctx-srep}
   :rfc    {:dele (.getBytes "Roughtime v1 delegation signature\0" "US-ASCII")
            :srep (.getBytes "Roughtime v1 response signature\0" "US-ASCII")}})

(def ecosystem
  {
   "Cloudflare"
   { ;; https://github.com/cloudflare/roughtime/
    :name "Cloudflare-Roughtime-2"
    :version "IETF-Roughtime"
    :version-no 0x8000000b ;; 0x80000008 also valid
    :supported-versions nil
    :msg-size 1012
    :public-key-type "ed25519",
    :public-key "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg="
    :addresses [{:protocol "udp"
                 :address "roughtime.cloudflare.com:2003" } ] }

   "Cloudflare-goog"
   { ;; https://github.com/cloudflare/roughtime/
    :name "Cloudflare-Roughtime"
    :version "Google-Roughtime"
    :version-no 0x00
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519",
    :public-key "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg="
    :addresses [{:protocol "udp"
                 :address "roughtime.cloudflare.com:2003" } ] }

   "int08h"
   { ;; https://github.com/int08h/roughenough
    :name "int08h-Roughtime"
    :version "IETF-Roughtime"
    :version-no 0x8000000c
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE="
    :addresses [{:protocol "udp"
                 :address "roughtime.int08h.com:2002"}]}

   "int08h-goog"
   { ;; https://github.com/int08h/roughenough
    :name "int08h-Roughtime"
    :version "IETF-Roughtime"
    :version-no 0x00
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE="
    :addresses [{:protocol "udp"
                 :address "roughtime.int08h.com:2002"}]}

   "roughtime.se"
   { ;; https://roughtime.se
    :name "roughtime.se"
    :version "IETF-Roughtime"
    :version-no 0x8000000c
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="
    :addresses [{:protocol "udp"
                 :address "roughtime.se:2002"}]}

   "TXRyan"
   {
    :name "time.txryan.com"
    :version "IETF-Roughtime"
    :version-no 0x8000000c
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA="
    :addresses [ {:protocol "udp"
                  :address "time.txryan.com:2002"}]}

   "TXRyan-goog"
   {
    :name "time.txryan.com"
    :version "Google-Roughtime"
    :version-no 0x00
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA="
    :addresses [ {:protocol "udp"
                  :address "time.txryan.com:2002"}]}

   "SturdyStatistics"
   {
    :name "Sturdy-Statistics"
    :version "IETF-Roughtime"
    :version-no 0x8000000c
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "NqIjwLopQn6yQChtE21Mb97dAbAPe5UOuTa0tOakgD8="
    :addresses [{:protocol "udp"
                 :address "roughtime.sturdystatistics.com:2002"}]}

   "SturdyStatistics-goog"
   {
    :name "Sturdy-Statistics"
    :version "IETF-Roughtime"
    :version-no 0x00
    :supported-versions nil
    :msg-size 1024
    :public-key-type "ed25519"
    :public-key "NqIjwLopQn6yQChtE21Mb97dAbAPe5UOuTa0tOakgD8="
    :addresses [{:protocol "udp"
                 :address "roughtime.sturdystatistics.com:2002"}]}
   })
