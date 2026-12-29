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

(def supported-versions
  "Sorted wire versions enabled on the default Ed25519 server identity."
  (vec (sort version-preference)))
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
            :srep (.getBytes "Roughtime v1 response signature\0" "US-ASCII")}
   :p384   {:dele (.getBytes "Roughtime 0x80000384 delegation signature\0" "US-ASCII")
            :srep (.getBytes "Roughtime 0x80000384 response signature\0" "US-ASCII")}})

;; Preserve the historical :version labels, even on Google presets that
;; inherited an IETF label. Only :version-no determines the request.
(defn- udp-preset
  ([name address version version-no public-key]
   (udp-preset name address version version-no "ed25519" public-key))
  ([name address version version-no key-type public-key]
   {:name name
    :addresses [{:protocol "udp" :address address}]
    :version version
    :version-no version-no
    :supported-versions nil
    :msg-size 1024
    :public-key-type key-type
    :public-key public-key}))

(def ecosystem
  "Static UDP presets. :version-no selects the wire format. See the README
   for the operator sources to check before updating a public key."
  (let [int08h-key "AW5uAoTSTDfG5NfY1bTh08GUnOqlRb+HVhbJ3ODJvsE="
        roughtime-se-key "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="
        txryan-key "iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA="
        sturdy-key "NqIjwLopQn6yQChtE21Mb97dAbAPe5UOuTa0tOakgD8="
        teax-key "84pMADvKUcSOq5RNbVRjVrjiU16Dxo2XV2Qkm+4DRTg="
        inutile-us-key "V7hnCRDc7iR2uv0VrmGu37Yn3ovdHjcDW8oiFGC7hh4="]
    {"Cloudflare-goog"
     (udp-preset "Cloudflare-Roughtime" "roughtime.cloudflare.com:2003"
                 "Google-Roughtime" 0 "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=")

     "int08h"
     (udp-preset "int08h-Roughtime" "roughtime.int08h.com:2002"
                 "IETF-Roughtime" 0x8000000c int08h-key)
     "int08h-goog"
     (udp-preset "int08h-Roughtime" "roughtime.int08h.com:2002"
                 "IETF-Roughtime" 0 int08h-key)

     "roughtime.se"
     (udp-preset "roughtime.se" "roughtime.se:2002"
                 "IETF-Roughtime" 0x8000000c roughtime-se-key)
     "roughtime.se-v1"
     (udp-preset "roughtime.se" "roughtime.se:5319"
                 "IETF-Roughtime" 1 roughtime-se-key)

     "TXRyan"
     (udp-preset "time.txryan.com" "time.txryan.com:2002"
                 "IETF-Roughtime" 0x8000000c txryan-key)
     "TXRyan-goog"
     (udp-preset "time.txryan.com" "time.txryan.com:2002"
                 "Google-Roughtime" 0 txryan-key)
     "TXRyan-v1"
     (udp-preset "time.txryan.com" "time.txryan.com:5319"
                 "IETF-Roughtime" 1 txryan-key)

     "SturdyStatistics"
     (udp-preset "Sturdy-Statistics" "roughtime.sturdystatistics.com:2002"
                 "IETF-Roughtime" 0x8000000c sturdy-key)
     "SturdyStatistics-goog"
     (udp-preset "Sturdy-Statistics" "roughtime.sturdystatistics.com:2002"
                 "IETF-Roughtime" 0 sturdy-key)
     "SturdyStatistics-v1"
     (udp-preset "Sturdy-Statistics" "roughtime.sturdystatistics.com:5319"
                 "IETF-Roughtime" 1 sturdy-key)
     "SturdyStatistics-p384"
     (udp-preset "Sturdy-Statistics-P384" "roughtime384.sturdystatistics.com:5319"
                 "Experimental-P384" 0x80000384 "ecdsa-p384"
                 "AwDMEfiYSfJWejbQ27ZWeVdT5sN2v1kxQVenmoduHCs2svKxbrcuJv4tpk62yKATRAAAAA==")

     "TimeNL"
     (udp-preset "TimeNL-Roughtime" "rough.time.nl:5319"
                 "IETF-Roughtime" 1 "v2CievhgKsxzlWPwIkYFUXeA51Akhkv5uhJCj1/kbiY=")
     "Alastyr"
     (udp-preset "roughtime.alastyr.com" "roughtime.alastyr.com:5319"
                 "IETF-Roughtime" 1 "uCfmrGsDiTLMBZdC13UrVpoirLyB734mYUAOoqSy9Vs=")
     "GNPK"
     (udp-preset "roughtime.gnpk.zip" "roughtime.gnpk.zip:5319"
                 "IETF-Roughtime" 1 "nfvS0Ds8q3bSIgwDmnNn+xPUj68K5W4upHuJIJ/QrSM=")

     "teax"
     (udp-preset "time.teax.dev" "time.teax.dev:2002"
                 "IETF-Roughtime" 0x8000000c teax-key)
     "teax-v1"
     (udp-preset "time.teax.dev" "time.teax.dev:5319"
                 "IETF-Roughtime" 1 teax-key)
     "Inutile-FR"
     (udp-preset "Inutile-Roughtime-FR" "fr.ntp.inutile.pro:2002"
                 "IETF-Roughtime" 0x8000000c "caVakKYAW26s2mDSfY21nI1ctN/w3kPBL8oGRAqLxRg=")
     "Inutile-ES"
     (udp-preset "Inutile-Roughtime-ES" "es.ntp.inutile.pro:2002"
                 "IETF-Roughtime" 0x8000000c "/z+14WcSjMU4evfyQoMKU8GGa5KSF9sW69tu3c+KBXs=")
     "Inutile-UK"
     (udp-preset "Inutile-Roughtime-UK" "uk.ntp.inutile.pro:2002"
                 "IETF-Roughtime" 0x8000000c "bUjS5xMA6FBRQzhriEs71uyQu0+JDf/TeZ0IFNTdJZ0=")
     "Inutile-US"
     (udp-preset "Inutile-Roughtime-US" "us.ntp.inutile.pro:2002"
                 "IETF-Roughtime" 0x8000000c inutile-us-key)
     "Inutile-US-v1"
     (udp-preset "Inutile-Roughtime-US" "us.ntp.inutile.pro:5319"
                 "IETF-Roughtime" 1 inutile-us-key)}))
