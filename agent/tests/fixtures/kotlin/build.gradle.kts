// Gradle build for the SEN-46 Kotlin attribution fixture.
//
// Produces a fat JAR (`app-all.jar`) so CI can launch it under a single
// `java -jar` invocation with the bundled JVMTI agent attached.  The
// fixture's only job is to issue one outbound connect() from a
// `suspend fun` in package `com.example.net`.

plugins {
    kotlin("jvm") version "1.9.24"
    application
    id("com.github.johnrengelman.shadow") version "8.1.1"
}

group = "com.example"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")
}

application {
    mainClass.set("com.example.net.ApiClientKt")
}

kotlin {
    // Keep line-number + source-file debug info so the JVMTI agent's
    // GetSourceFileName resolves `ApiClient.kt` for attribution.
    compilerOptions {
        freeCompilerArgs.add("-Xdebug")
    }
}

tasks.shadowJar {
    archiveBaseName.set("app")
    archiveClassifier.set("all")
    archiveVersion.set("")
}
