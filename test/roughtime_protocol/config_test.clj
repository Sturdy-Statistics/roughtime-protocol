(ns roughtime-protocol.config-test
  (:require [clojure.test :refer [deftest is testing]]
            [roughtime-protocol.client :as client]
            [roughtime-protocol.config :as config]
            [roughtime-protocol.request :as request]
            [roughtime-protocol.srv :as srv]
            [roughtime-protocol.util :as u]))

(deftest cloudflare-google-only
  (is (not (contains? config/ecosystem "Cloudflare")))
  (let [server (config/ecosystem "Cloudflare-goog")]
    (is (= 0 (:version-no server)))
    (is (= 1024 (:msg-size server)))
    (is (= "0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=" (:public-key server)))
    (is (= [{:protocol "udp" :address "roughtime.cloudflare.com:2003"}]
           (:addresses server)))))

(deftest sturdy-statistics-p384
  (let [server (config/ecosystem "SturdyStatistics-p384")
        pin "AwDMEfiYSfJWejbQ27ZWeVdT5sN2v1kxQVenmoduHCs2svKxbrcuJv4tpk62yKATRAAAAA=="]
    (when (is (some? server))
      (is (= [{:protocol "udp" :address "roughtime384.sturdystatistics.com:5319"}]
             (:addresses server)))
      (is (= "ecdsa-p384" (:public-key-type server)))
      (is (= pin (:public-key server)))
      (is (= 0x80000384 (:version-no server)))
      (let [packet (client/build-request-packet server nil)
            parsed (request/parse-request packet {:algorithm :ecdsa-p384})]
        (is (= 1036 (alength packet)))
        (is (= [0x80000384] (:client-vers parsed)))
        (is (u/bytes= (srv/srv-value (u/b64->bytes pin)) (get-in parsed [:message "SRV"])))))))

(deftest verified-udp-presets
  ;; Check each reviewed pin against its own endpoint, including each region.
  (doseq [[alias address version key]
          [["TimeNL" "rough.time.nl:5319" 1
            "v2CievhgKsxzlWPwIkYFUXeA51Akhkv5uhJCj1/kbiY="]
           ["Alastyr" "roughtime.alastyr.com:5319" 1
            "uCfmrGsDiTLMBZdC13UrVpoirLyB734mYUAOoqSy9Vs="]
           ["GNPK" "roughtime.gnpk.zip:5319" 1
            "nfvS0Ds8q3bSIgwDmnNn+xPUj68K5W4upHuJIJ/QrSM="]
           ["roughtime.se" "roughtime.se:2002" 0x8000000c
            "S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="]
           ["roughtime.se-v1" "roughtime.se:5319" 1
            (:public-key (config/ecosystem "roughtime.se"))]
           ["TXRyan-v1" "time.txryan.com:5319" 1
            (:public-key (config/ecosystem "TXRyan"))]
           ["SturdyStatistics-v1" "roughtime.sturdystatistics.com:5319" 1
            (:public-key (config/ecosystem "SturdyStatistics"))]
           ["teax" "time.teax.dev:2002" 0x8000000c
            "84pMADvKUcSOq5RNbVRjVrjiU16Dxo2XV2Qkm+4DRTg="]
           ["teax-v1" "time.teax.dev:5319" 1
            (:public-key (config/ecosystem "teax"))]
           ["Inutile-FR" "fr.ntp.inutile.pro:2002" 0x8000000c
            "caVakKYAW26s2mDSfY21nI1ctN/w3kPBL8oGRAqLxRg="]
           ["Inutile-ES" "es.ntp.inutile.pro:2002" 0x8000000c
            "/z+14WcSjMU4evfyQoMKU8GGa5KSF9sW69tu3c+KBXs="]
           ["Inutile-UK" "uk.ntp.inutile.pro:2002" 0x8000000c
            "bUjS5xMA6FBRQzhriEs71uyQu0+JDf/TeZ0IFNTdJZ0="]
           ["Inutile-US" "us.ntp.inutile.pro:2002" 0x8000000c
            "V7hnCRDc7iR2uv0VrmGu37Yn3ovdHjcDW8oiFGC7hh4="]
           ["Inutile-US-v1" "us.ntp.inutile.pro:5319" 1
            (:public-key (config/ecosystem "Inutile-US"))]]]
    (testing alias
      (let [server (config/ecosystem alias)]
        (when (is (some? server))
          (is (= [{:protocol "udp" :address address}] (:addresses server)))
          (is (= "ed25519" (:public-key-type server)))
          (is (= key (:public-key server)))
          (is (= 1024 (:msg-size server)))
          (is (= version (:version-no server)))
          (let [packet (client/build-request-packet server nil)]
            (is (= 1036 (alength packet)))
            (is (= version (:version (request/parse-request packet))))))))))
