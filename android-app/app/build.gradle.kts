plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.koromaleonetech.official"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.koromaleonetech.official"
        minSdk = 23
        // Android 10-compatible target while retaining a current compile SDK.
        targetSdk = 28
        versionCode = 3
        versionName = "1.0.2"
    // Stable signing-key cache verification build; keep this version unchanged.
    }

    signingConfigs {
        getByName("debug") {
            // Explicitly retain both signature schemes for older Android installers.
            enableV1Signing = true
            enableV2Signing = true
        }
    }

    buildTypes {
        getByName("debug") {
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions { jvmTarget = "17" }
}
