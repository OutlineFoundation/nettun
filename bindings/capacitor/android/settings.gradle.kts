pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        id("com.android.library") version "8.13.0"
        id("org.jetbrains.kotlin.android") version "2.1.0"
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "nettun-capacitor-android"

// The Kotlin binding, as a composite build.
includeBuild("../../kotlin") {
    dependencySubstitution {
        substitute(module("org.nettun:nettun")).using(project(":nettun"))
    }
}
