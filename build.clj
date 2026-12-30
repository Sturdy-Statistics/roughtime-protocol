(ns build
  (:require
   [clojure.string :as string]
   [clojure.tools.build.api :as b]
   [deps-deploy.deps-deploy :as dd]))

;;; Project coordinates and paths
(def lib 'com.sturdystats/roughtime-protocol)
(def signing-key "7B071D29C214D038FD01F297BE9B4079D8721CDF")

(def basis     (b/create-basis {:project "deps.edn"}))
(def class-dir "target/classes")
(def target    "target")

;;; Git helpers
(defn git-describe-last-tag
  "Returns the last tag (string) or nil if none."
  []
  (try
    (let [out (b/git-process {:git-args ["describe" "--tags" "--abbrev=0"]})
          tag (some-> out string/trim)]
      (when (seq tag) tag))
    (catch Throwable _ nil)))

(defn git-short-sha []
  (-> (b/git-process {:git-args ["rev-parse" "--short" "HEAD"]})
      str
      string/trim))

(defn normalize-tag->version [tag]
  ;; Strip common leading "v"
  (if (and tag (string/starts-with? tag "v"))
    (subs tag 1)
    tag))

(defn git-exact-tag []
  (try
    (let [out (b/git-process {:git-args ["describe" "--tags" "--exact-match"]})
          tag (some-> out string/trim)]
      (when (seq tag) tag))
    (catch Throwable _ nil)))

(defn- library-version []
  (let [sha   (git-short-sha)
        exact (some-> (git-exact-tag) normalize-tag->version)
        last  (some-> (git-describe-last-tag) normalize-tag->version)]
    (cond
      exact exact
      last  (format "%s-g%s" last sha)
      :else (format "0.1.%s-g%s" (b/git-count-revs {}) sha))))

;;; Tasks

(defn clean
  "Delete the target/ directory."
  [_]
  (b/delete {:path target})
  (println "Cleaned" target))

(defn prepare
  [_]
  (b/copy-dir {:src-dirs ["src"]
               :target-dir class-dir}))

(defn- write-pom [version]
  (b/write-pom
   {:class-dir class-dir
    :lib       lib
    :version   version
    :basis     basis
    :src-dirs  ["src"]
    :pom-data
    [[:description "Clojure implementation of the RoughTime protocol."]
     [:url "https://github.com/Sturdy-Statistics/roughtime-protocol"]
     [:licenses
      [:license
       [:name "Apache License 2.0"]
       [:url "https://www.apache.org/licenses/LICENSE-2.0"]]]
     [:scm
      [:tag (git-describe-last-tag)]
      [:url "https://github.com/Sturdy-Statistics/roughtime-protocol"]
      [:connection "scm:git:https://github.com/Sturdy-Statistics/roughtime-protocol.git"]]]}))

(defn jar
  "Create a thin JAR (not standalone) with a POM."
  [_]
  (let [version (library-version)
        jar-file (format "%s/%s-%s.jar" target (name lib) version)]
    (clean nil)
    (prepare nil)
    (write-pom version)
    (b/jar {:class-dir class-dir :jar-file jar-file})
    (println "Wrote jar:" jar-file)
    {:jar-file jar-file}))

(defn benchmark
  "Build a standalone, offline throughput benchmark independently of the library JAR."
  [_]
  (let [classes "target/benchmark-classes"
        output "target/roughtime-benchmark.jar"
        main 'load-test.sweep
        basis (b/create-basis {:project "deps.edn" :aliases [:benchmark]})]
    (b/delete {:path classes})
    (b/compile-clj {:basis basis :src-dirs ["src" "bench"]
                    :class-dir classes :ns-compile [main]})
    (spit (str classes "/benchmark.edn")
          (pr-str {:commit (git-short-sha)
                   :bcprov (get-in basis [:libs 'org.bouncycastle/bcprov-jdk18on :mvn/version])}))
    (b/uber {:basis basis :class-dir classes :uber-file output :main main})
    (println "Wrote" output)))

(defn deploy
  "Build and deploy to Clojars."
  [_]
  (when-not (git-exact-tag)
    (throw (ex-info "Refusing to deploy: not on an exact git tag" {})))
  (let [{:keys [jar-file]} (jar nil)]
    (dd/deploy
     {:installer      :remote
      :artifact       jar-file
      :pom-file       (b/pom-path {:class-dir class-dir :lib lib})
      :sign-releases? true
      :sign-key-id    signing-key})
    (println "Deployed jar:" jar-file)))
