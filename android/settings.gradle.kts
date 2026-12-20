pluginManagement {
    repositories {
        google()
        // Google's mirror of Maven Central, first: Maven Central rate-limits
        // shared CI addresses (HTTP 429). Same artifacts, same checksums.
        maven("https://maven-central.storage-download.googleapis.com/maven2/")
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        // Google's mirror of Maven Central, first: Maven Central rate-limits
        // shared CI addresses (HTTP 429). Same artifacts, same checksums.
        maven("https://maven-central.storage-download.googleapis.com/maven2/")
        mavenCentral()
    }
}
rootProject.name = "MustelaVPN"
include(":app")
