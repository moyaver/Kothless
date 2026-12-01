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
        namespace = "io.yavero.kothless"
        compileSdk = libs.versions.android.compileSdk.get().toInt()
        minSdk = libs.versions.android.minSdk.get().toInt()

        withHostTest {}
        withDeviceTest {
            instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }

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
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(libs.nimbus.jose.jwt)
        }
        getByName("androidDeviceTest").dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
            implementation(libs.androidx.test.runner)
            implementation(libs.androidx.test.ext.junit)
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
        artifactId = "kothless",
        version = version.toString(),
    )

    pom {
        name.set("Kothless")
        description.set(
            "Device-bound ECDSA P-256 hardware key signing and challenge-response authentication " +
                "for Kotlin Multiplatform (Android Keystore, iOS Secure Enclave, and JVM).",
        )
        inceptionYear.set("2024")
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
