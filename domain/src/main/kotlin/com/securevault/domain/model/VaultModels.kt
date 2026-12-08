package com.securevault.domain.model

enum class VaultItemType {
    PHOTO,
    VIDEO,
    PDF,
    DOCUMENT,
    ARCHIVE,
    OTHER
}

data class VaultFolder(
    val id: String,
    val parentId: String?,
    val name: String,
    val createdAtEpochMs: Long,
    val itemCount: Int = 0
)

data class VaultItem(
    val id: String,
    val folderId: String?,
    val displayName: String,
    val mimeType: String,
    val itemType: VaultItemType,
    val sizeBytes: Long,
    val blobUuid: String,
    val thumbnailUuid: String?,
    val wrappedFdk: ByteArray,
    val keyVersion: Int,
    val importedAtEpochMs: Long,
    val isTrashed: Boolean = false,
    val trashedAtEpochMs: Long? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultItem) return false
        return id == other.id &&
            folderId == other.folderId &&
            displayName == other.displayName &&
            mimeType == other.mimeType &&
            itemType == other.itemType &&
            sizeBytes == other.sizeBytes &&
            blobUuid == other.blobUuid &&
            thumbnailUuid == other.thumbnailUuid &&
            wrappedFdk.contentEquals(other.wrappedFdk) &&
            keyVersion == other.keyVersion &&
            importedAtEpochMs == other.importedAtEpochMs &&
            isTrashed == other.isTrashed &&
            trashedAtEpochMs == other.trashedAtEpochMs
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + (folderId?.hashCode() ?: 0)
        result = 31 * result + displayName.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + itemType.hashCode()
        result = 31 * result + sizeBytes.hashCode()
        result = 31 * result + blobUuid.hashCode()
        result = 31 * result + (thumbnailUuid?.hashCode() ?: 0)
        result = 31 * result + wrappedFdk.contentHashCode()
        result = 31 * result + keyVersion
        result = 31 * result + importedAtEpochMs.hashCode()
        result = 31 * result + isTrashed.hashCode()
        result = 31 * result + (trashedAtEpochMs?.hashCode() ?: 0)
        return result
    }
}

data class VaultStats(
    val totalFiles: Int,
    val totalFolders: Int,
    val trashedFiles: Int,
    val totalEncryptedBytes: Long
)

data class VaultSecuritySettings(
    val autoLockDelaySeconds: Int = 0, // 0 = immediate on background
    val idleTimeoutSeconds: Int = 120, // 2 minutes
    val biometricEnabled: Boolean = false,
    val biometricMaxAgeHours: Int = 24,
    val autoWipeThreshold: Int = 0, // 0 = disabled
    val trashRetentionDays: Int = 30
)

data class DeviceSecurityPosture(
    val isRootedSuspected: Boolean,
    val isDebuggerAttached: Boolean,
    val isDebuggableBuild: Boolean,
    val isHookFrameworkSuspected: Boolean,
    val isSignatureValid: Boolean,
    val hardwareBackingSummary: String,
    val warnings: List<String>
) {
    val hasWarnings: Boolean
        get() = warnings.isNotEmpty() || !isSignatureValid
}
