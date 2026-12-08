# Strip all Android Log calls in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int i(...);
    public static int w(...);
    public static int d(...);
    public static int e(...);
    public static int wtf(...);
}

-assumenosideeffects class kotlin.io.ConsoleKt {
    public static void println(...);
}

# Repackage obfuscated classes cleanly
-repackageclasses 'o'
-allowaccessmodification
-optimizationpasses 5

# Preserve Tink & SQLCipher JNI/Crypto entries
-keep class com.google.crypto.tink.** { *; }
-keep class net.zetetic.database.** { *; }
