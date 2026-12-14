import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// The version follows the desktop app (CMakeLists.txt, core/Cargo.toml).
val mustelaVersion: String = Regex("""project\(MustelaVPN VERSION ([0-9.]+)""")
    .find(rootProject.file("../CMakeLists.txt").readText())?.groupValues?.get(1) ?: error("No version in CMakeLists.txt")
val abis = (findProperty("mustela.abis") as String? ?: "arm64-v8a").split(',').map(String::trim).filter(String::isNotEmpty)

android {
    namespace = "net.mustela.vpn"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "net.mustela.vpn"
        minSdk = 29
        targetSdk = 35
        versionName = mustelaVersion
        versionCode = mustelaVersion.split('.').fold(0) { code, part -> code * 100 + part.toInt() }
        ndk { abiFilters += abis }
        externalNativeBuild { cmake { arguments += listOf("-DANDROID_STL=c++_static") } }
    }

    signingConfigs {
        // A release key from the environment, when one is supplied.
        val keystore = System.getenv("MUSTELA_KEYSTORE")
        if (keystore != null) create("release") {
            storeFile = file(keystore)
            storePassword = System.getenv("MUSTELA_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("MUSTELA_KEY_ALIAS")
            keyPassword = System.getenv("MUSTELA_KEY_PASSWORD")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Without a release key the APK is signed with the debug key, so
            // test builds install; publish only builds signed with a release key.
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    externalNativeBuild {
        cmake { path = file("../native/CMakeLists.txt") }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // Uncompressed and page-aligned, so Android maps them in place.
        jniLibs.useLegacyPackaging = false
    }
}

kotlin { jvmToolchain(17) }

/** Uses the desktop app's icon (ui/assets/mustela.png) as the launcher icon. */
abstract class LauncherIcon : DefaultTask() {
    @get:InputFile abstract val source: RegularFileProperty
    @get:OutputDirectory abstract val output: DirectoryProperty

    @TaskAction
    fun copy() {
        val directory = output.get().dir("mipmap-xxxhdpi").asFile
        directory.mkdirs()
        source.get().asFile.copyTo(directory.resolve("ic_launcher.png"), overwrite = true)
    }
}

val launcherIcon = tasks.register<LauncherIcon>("launcherIcon") {
    source.set(rootProject.file("../ui/assets/mustela.png"))
    output.set(layout.buildDirectory.dir("generated/launcher-icon"))
}

androidComponents {
    onVariants { variant -> variant.sources.res?.addGeneratedSourceDirectory(launcherIcon, LauncherIcon::output) }
}
