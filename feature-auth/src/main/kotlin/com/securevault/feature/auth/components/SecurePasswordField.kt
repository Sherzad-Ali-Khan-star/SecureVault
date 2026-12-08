package com.securevault.feature.auth.components

import android.graphics.Typeface
import android.os.Build
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.TypedValue
import android.view.ActionMode
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.securevault.core.crypto.SecureMemory

/**
 * Hardened password input field backed by a native [EditText] so we can:
 * 1. Enforce `IME_FLAG_NO_PERSONALIZED_LEARNING` (incognito keyboard).
 * 2. Disable autofill (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`).
 * 3. Disable suggestions, spellcheck, selection, and clipboard copy/cut/share actions.
 * 4. Extract characters directly into a wipeable [CharArray] without creating a Kotlin [String].
 * 5. Block obscured tapjacking touches (`filterTouchesWhenObscured = true`).
 */
@Composable
fun HardenedPasswordField(
    label: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    allowPaste: Boolean = false,
    onCharsChanged: (CharArray) -> Unit,
    onImeDone: () -> Unit = {}
) {
    var passwordVisible by remember { mutableStateOf(false) }
    var editTextRef by remember { mutableStateOf<EditText?>(null) }

    val textColor = MaterialTheme.colorScheme.onSurface.toArgb()
    val hintColor = MaterialTheme.colorScheme.onSurfaceVariant.toArgb()
    val borderColor = if (enabled) {
        MaterialTheme.colorScheme.outline
    } else {
        MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)
    }

    DisposableEffect(Unit) {
        onDispose {
            editTextRef?.text?.let { editable ->
                val len = editable.length
                if (len > 0) {
                    editable.replace(0, len, "\u0000".repeat(len))
                    editable.clear()
                }
            }
        }
    }

    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 6.dp)
        )
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, borderColor, RoundedCornerShape(12.dp))
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 4.dp)
            ) {
                AndroidView(
                    modifier = Modifier
                        .weight(1f)
                        .semantics { contentDescription = label },
                    factory = { ctx ->
                        EditText(ctx).apply {
                            background = null
                            isSingleLine = true
                            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
                            typeface = Typeface.MONOSPACE
                            setTextColor(textColor)
                            setHintTextColor(hintColor)
                            filterTouchesWhenObscured = true
                            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                setAutofillHints(null)
                            }
                            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                                EditorInfo.IME_FLAG_NO_EXTRACT_UI or
                                EditorInfo.IME_ACTION_DONE
                            inputType = InputType.TYPE_CLASS_TEXT or
                                InputType.TYPE_TEXT_VARIATION_PASSWORD or
                                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS

                            if (!allowPaste) {
                                isLongClickable = false
                                setTextIsSelectable(false)
                                customSelectionActionModeCallback = BlockedActionModeCallback
                                customInsertionActionModeCallback = BlockedActionModeCallback
                            }

                            setOnEditorActionListener { _, actionId, _ ->
                                if (actionId == EditorInfo.IME_ACTION_DONE) {
                                    onImeDone()
                                    true
                                } else {
                                    false
                                }
                            }

                            addTextChangedListener(object : TextWatcher {
                                override fun beforeTextChanged(
                                    s: CharSequence?,
                                    start: Int,
                                    count: Int,
                                    after: Int
                                ) = Unit

                                override fun onTextChanged(
                                    s: CharSequence?,
                                    start: Int,
                                    before: Int,
                                    count: Int
                                ) = Unit

                                override fun afterTextChanged(s: Editable?) {
                                    val len = s?.length ?: 0
                                    val buf = CharArray(len)
                                    if (s != null && len > 0) {
                                        s.getChars(0, len, buf, 0)
                                    }
                                    onCharsChanged(buf)
                                }
                            })

                            editTextRef = this
                        }
                    },
                    update = { view ->
                        view.isEnabled = enabled
                        view.setTextColor(textColor)
                        val desiredVariation = if (passwordVisible) {
                            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                        } else {
                            InputType.TYPE_TEXT_VARIATION_PASSWORD
                        }
                        val desiredType = InputType.TYPE_CLASS_TEXT or
                            desiredVariation or
                            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                        if (view.inputType != desiredType) {
                            val selStart = view.selectionStart.coerceAtLeast(0)
                            val selEnd = view.selectionEnd.coerceAtLeast(0)
                            view.inputType = desiredType
                            view.typeface = Typeface.MONOSPACE
                            view.setSelection(
                                selStart.coerceAtMost(view.text?.length ?: 0),
                                selEnd.coerceAtMost(view.text?.length ?: 0)
                            )
                        }
                    }
                )

                IconButton(
                    onClick = { passwordVisible = !passwordVisible },
                    enabled = enabled
                ) {
                    Icon(
                        imageVector = if (passwordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                        contentDescription = if (passwordVisible) "Hide $label" else "Show $label"
                    )
                }
            }
        }
    }
}

private object BlockedActionModeCallback : ActionMode.Callback {
    override fun onCreateActionMode(mode: ActionMode?, menu: Menu?): Boolean = false
    override fun onPrepareActionMode(mode: ActionMode?, menu: Menu?): Boolean = false
    override fun onActionItemClicked(mode: ActionMode?, item: MenuItem?): Boolean = false
    override fun onDestroyActionMode(mode: ActionMode?) = Unit
}

/**
 * Helper to wipe a [CharArray] held in transient Compose state.
 */
fun wipeCharArray(chars: CharArray) {
    SecureMemory.wipe(chars)
}
