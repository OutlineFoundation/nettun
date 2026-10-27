pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "nettun-sample"
include(":app")

// The Kotlin binding, as a composite build: no publishing needed.
includeBuild("../../bindings/kotlin") {
    dependencySubstitution {
        substitute(module("org.nettun:nettun")).using(project(":nettun"))
    }
}
