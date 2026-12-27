/**
 * @file OpenFirmwareDocuments.kt
 * @brief Multi-file picker that opens in Downloads and accepts any file type.
 *
 * The standard OpenMultipleDocuments contract cannot set the start folder.
 * Firmware lives in Downloads, so the system picker opens there instead of
 * the last place or the Photos tab.
 */

package com.embeddedwiz.mcunix.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.result.contract.ActivityResultContract

class OpenFirmwareDocuments : ActivityResultContract<Array<String>, List<Uri>?>() {
    override fun createIntent(context: Context, input: Array<String>): Intent {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            type = if (input.size == 1) input[0] else "*/*"
            if (input.size > 1) putExtra(Intent.EXTRA_MIME_TYPES, input)
        }
        try {
            intent.putExtra(
                DocumentsContract.EXTRA_INITIAL_URI,
                DocumentsContract.buildRootUri(
                    "com.android.providers.downloads.documents", "downloads"
                )
            )
        } catch (_: Exception) {
            // Some file managers ignore the hint; the picker then opens where it likes.
        }
        return intent
    }

    override fun parseResult(resultCode: Int, intent: Intent?): List<Uri>? {
        if (resultCode != Activity.RESULT_OK || intent == null) return null
        val clip = intent.clipData
        return if (clip != null) {
            (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri }
        } else {
            intent.data?.let { listOf(it) }
        }
    }
}
