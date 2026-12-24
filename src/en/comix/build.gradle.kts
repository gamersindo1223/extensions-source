import io.github.keiyoushi.gradle.api.ContentWarning

plugins {
    alias(kei.plugins.extension)
}

keiyoushi {
    name = "Comix"
    versionCode = 127
    contentWarning = ContentWarning.MIXED
    libVersion = "1.6"

    source {
        lang = "en"
        baseUrl {
            mirrors(
                "https://comix.li",
                "https://comix.st",
                "https://comix.ws",
                "https://comix.to",
            )
        }
    }

    deeplink {
        host("comix.li")
        host("www.comix.li")
        host("comix.st")
        host("www.comix.st")
        host("comix.ws")
        host("www.comix.ws")
        host("comix.to")
        host("www.comix.to")
        path("/title/..*")
    }
}

dependencies {
    // Pure-JVM tests for the parsing helpers (DTO description fallback, query
    // canonicalisation, keystream math) - they need no Android runtime.
    // The extension plugin adds the shared libraries as compileOnly, which a unit-test
    // compile classpath does not inherit, so they are repeated here for the test source set.
    testImplementation(libs.junit)
    testImplementation(libs.bundles.common)
    testImplementation(libs.tachiyomi.lib.v16)
}

// The extension plugin points `main` at src/; the unit-test source set keeps Gradle's
// default (src/test/java), so point it at the repo's src/test directory explicitly.
// KSP is only for the extension's @Source class: running it on the test source set
// fails ("no @Source class found"), so that per-variant KSP task is disabled.
android {
    testOptions {
        // SManga/SChapter are Android stubs in a plain JVM test; return defaults instead
        // of throwing "Stub!" so the DTO mapping can be checked without a device.
        unitTests.isReturnDefaultValues = true
    }
    sourceSets {
        named("test") {
            java.directories.clear()
            java.directories.add("test")
            kotlin.directories.clear()
            kotlin.directories.add("test")
        }
    }
}

tasks.configureEach {
    if (name.startsWith("ksp") && name.endsWith("UnitTestKotlin")) {
        enabled = false
    }
}
