import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidKmpLibrary)
    alias(libs.plugins.vanniktech.mavenPublish)
}

group = "io.yavero"
version = "0.1.0"

kotlin {
    explicitApi()

    android {
        namespace = "io.yavero.kothless.ktor"
        compileSdk = libs.versions.android.compileSdk.get().toInt()
        minSdk = libs.versions.android.minSdk.get().toInt()

        withHostTest {}

        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonMain.dependencies {
            api(project(":library"))
            implementation(libs.ktor.client.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(libs.ktor.client.cio)
        }
    }
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent ||
        providers.environmentVariable("ORG_GRADLE_PROJECT_signingInMemoryKey").isPresent
    ) {
        signAllPublications()
    }

    coordinates(
        groupId = group.toString(),
        artifactId = "kothless-ktor",
        version = version.toString(),
    )

    pom {
        name.set("Kothless Ktor")
        description.set(
            "Ktor Client plugin for automatic RFC 9449 DPoP proof signing and DPoP-Nonce retry " +
                "backed by hardware keys via Kothless.",
        )
        inceptionYear.set("2026")
        url.set("https://github.com/moyaver/Kothless")

        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("repo")
            }
        }

        developers {
            developer {
                id.set("moyaver")
                name.set("Mohammad Jaber")
                url.set("https://github.com/moyaver")
            }
        }

        scm {
            url.set("https://github.com/moyaver/Kothless")
            connection.set("scm:git:git://github.com/moyaver/Kothless.git")
            developerConnection.set("scm:git:ssh://git@github.com:moyaver/Kothless.git")
        }
    }
}
