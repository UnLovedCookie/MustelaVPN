import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

plugins {
    id("com.android.application")
}

// The version follows the desktop app (CMakeLists.txt, core/Cargo.toml).
val mustelaVersion: String = Regex("""project\(MustelaVPN VERSION ([0-9.]+)""")
    .find(rootProject.file("../CMakeLists.txt").readText())?.groupValues?.get(1) ?: error("No version in CMakeLists.txt")
val abis = (findProperty("mustela.abis") as String? ?: "arm64-v8a").split(',').map(String::trim).filter(String::isNotEmpty)

android {
    namespace = "net.mustela.vpn"
    compileSdk = 35
    ndkVersion = "27.3.13750724"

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
        // CI keeps one debug key between runs (MUSTELA_DEBUG_KEYSTORE), so
        // each test build installs over the last. Without this Gradle looks
        // for its own debug key elsewhere and makes a new one every run.
        System.getenv("MUSTELA_DEBUG_KEYSTORE")?.let { path ->
            getByName("debug") {
                storeFile = file(path)
                storePassword = "android"
                keyAlias = "androiddebugkey"
                keyPassword = "android"
            }
        }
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
        cmake {
            path = file("../native/CMakeLists.txt")
            version = "3.31.5"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // Compressed: the APK people download is less than half the size. Android unpacks the library at install.
        jniLibs.useLegacyPackaging = true
        // Kotlin's reflection metadata, which nothing here reads.
        resources.excludes += "kotlin/**"
    }
}

/**
 * The desktop app's images (ui/assets): its icon as the launcher icon and
 * the provider logos as drawables, so both apps show the same artwork.
 */
abstract class DesktopAssets : DefaultTask() {
    @get:InputDirectory abstract val source: DirectoryProperty
    @get:OutputDirectory abstract val output: DirectoryProperty

    @TaskAction
    fun copy() {
        val assets = source.get().asFile
        val mipmap = output.get().dir("mipmap-xxxhdpi").asFile.apply { mkdirs() }
        val drawable = output.get().dir("drawable-nodpi").asFile.apply { mkdirs() }
        assets.resolve("mustela.png").copyTo(mipmap.resolve("ic_launcher.png"), overwrite = true)
        assets.listFiles { file -> file.extension == "png" }!!.forEach { image ->
            image.copyTo(drawable.resolve("logo_${image.nameWithoutExtension}.png"), overwrite = true)
        }
    }
}

val desktopAssets = tasks.register<DesktopAssets>("desktopAssets") {
    source.set(rootProject.file("../ui/assets"))
    output.set(layout.buildDirectory.dir("generated/desktop-assets"))
}

androidComponents {
    onVariants { variant -> variant.sources.res?.addGeneratedSourceDirectory(desktopAssets, DesktopAssets::output) }
}
