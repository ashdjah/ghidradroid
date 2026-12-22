plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val updateKeystore = System.getenv("ANDROID_KEYSTORE_FILE")?.takeIf { it.isNotBlank() }

android {
    namespace = "com.ghidradroid.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.ghidradroid.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 12
        versionName = "0.7.1-alpha"
    }

    signingConfigs {
        if (updateKeystore != null) {
            create("update") {
                storeFile = file(updateKeystore)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            if (updateKeystore != null) {
                signingConfig = signingConfigs.getByName("update")
            }
        }
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.webkit:webkit:1.12.1")
}
