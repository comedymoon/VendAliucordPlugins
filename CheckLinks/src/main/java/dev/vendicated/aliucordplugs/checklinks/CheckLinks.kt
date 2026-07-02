/*
 * Ven's Aliucord Plugins
 * Copyright (C) 2021 Vendicated
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
*/

package dev.vendicated.aliucordplugs.checklinks

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.text.Editable
import android.text.SpannableString
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.text.style.ForegroundColorSpan
import android.text.style.URLSpan
import android.view.View
import android.widget.*
import androidx.viewbinding.ViewBinding
import com.aliucord.*
import com.aliucord.annotations.AliucordPlugin
import com.aliucord.api.SettingsAPI
import com.aliucord.entities.Plugin
import com.aliucord.fragments.SettingsPage
import com.aliucord.patcher.Hook
import com.aliucord.utils.DimenUtils
import com.aliucord.views.TextInput
import com.discord.app.AppDialog
import com.discord.utilities.view.text.TextWatcher
import com.lytefast.flexinput.R
import dev.vendicated.aliucordplugs.checklinks.*
import java.lang.reflect.Method
import java.security.MessageDigest
import java.util.*

class MoreInfoModal(private val data: Map<String, Entry>) : SettingsPage() {
    override fun onViewBound(view: View) {
        super.onViewBound(view)
        setActionBarTitle("URL info")

        val ctx = view.context
        val p = DimenUtils.defaultPadding
        val p2 = p / 2

        TableLayout(ctx).let { table ->
            for ((key, value) in data.toList().sortedBy { (_, value) -> value.result }.reversed()) {
                TableRow(ctx).let { row ->
                    TextView(ctx, null, 0, R.i.UiKit_TextView).apply {
                        text = key
                        setPadding(p, p2, p, p2)
                        row.addView(this)
                    }
                    TextView(ctx, null, 0, R.i.UiKit_TextView).apply {
                        text = value.result
                        setPadding(p, p2, p, p2)
                        row.addView(this)
                    }
                    table.addView(row)
                }
            }
            addView(table)
        }
    }
}

class CheckLinksSettings(private val settings: SettingsAPI) : SettingsPage() {
    override fun onViewBound(view: View) {
        super.onViewBound(view)
        setActionBarTitle("CheckLinks Settings")
        val ctx = view.context

        TextInput(ctx, "VirusTotal API Key").run {
            editText.run {
                maxLines = 1
                setText(settings.getString("apiKey", ""))
                addTextChangedListener(object : TextWatcher() {
                    override fun beforeTextChanged(s: CharSequence, start: Int, count: Int, after: Int) {}
                    override fun onTextChanged(s: CharSequence, start: Int, before: Int, count: Int) {}
                    override fun afterTextChanged(s: Editable) {
                        settings.setString("apiKey", s.toString().trim())
                    }
                })
            }
            addView(this)
        }
    }
}

private fun checkLink(url: String, apiKey: String): Map<String, Entry> {
    val digest = MessageDigest.getInstance("SHA-256")
    val hash = digest.digest(url.toByteArray(Charsets.UTF_8))
    val urlId = hash.joinToString("") { "%02x".format(it) }

    return Http.Request("https://www.virustotal.com/api/v3/urls/$urlId", "GET").apply {
        setHeader("x-apikey", apiKey)
        setHeader("Accept", "application/json")
    }.execute()
     .json(CachedUrlInfo::class.java)
     .data.attributes.last_analysis_results
}


@AliucordPlugin
class CheckLinks : Plugin() {
    init {
        settingsTab = SettingsTab(
            CheckLinksSettings::class.java,
            SettingsTab.Type.PAGE
        ).withArgs(settings)
    }

    @SuppressLint("SetTextI18n")
    override fun start(ctx: Context) {
        var getBinding: Method? = null

        val dialogTextId = Utils.getResId("masked_links_body_text", "id")

        patcher.patch(
            b.a.a.g.a::class.java.getMethod("onViewBound", View::class.java),
            Hook { param ->
                val dialog = param.thisObject as AppDialog
                val url = dialog.arguments?.getString("WIDGET_SPOOPY_LINKS_DIALOG_URL")
                    ?: return@Hook

                if (getBinding == null) {
                    b.a.a.g.a::class.java.declaredMethods.find {
                        ViewBinding::class.java.isAssignableFrom(it.returnType)
                    }?.let {
                        Logger("CheckLinks").info("Found obfuscated getBinding(): ${it.name}()")
                        getBinding = it
                    } ?: run {
                        Logger("CheckLinks").error("Couldn't find obfuscated getBinding()", null)
                        return@Hook
                    }
                }
                val binding = getBinding!!.invoke(dialog) as ViewBinding
                val text = binding.root.findViewById<TextView>(dialogTextId)
                text.text = "Checking URL $url..."

                Utils.threadPool.execute {
                    var content: CharSequence = ""
                    var data: Map<String, Entry>? = null
                    val apiKey = settings.getString("apiKey", "")

                    if (apiKey.isEmpty()) {
                        content = "Failed to check URL $url. You didn't fill your API keys in."
                    } else {
                        try {
                            data = checkLink(url, apiKey)

                            val counts = IntArray(4)
                            data.values.forEach { v ->
                                when (v.result) {
                                    "clean" -> counts[0]++
                                    "phishing" -> counts[1]++
                                    "malicious" -> counts[2]++
                                    else -> counts[3]++
                                }
                            }

                            val malicious = counts[1] + counts[2]
                            if (malicious > 0) {
                                val builder = SpannableStringBuilder()
                                builder.append("URL $url is ${if (malicious > 2) "likely" else "possibly"} malicious. ")
                                val startColor = builder.length
                                builder.append("$malicious")
                                val endColor = builder.length
                                builder.append(" engines flagged it as malicious.")

                                builder.setSpan(
                                    ForegroundColorSpan(Color.parseColor("#E53935")),
                                    startColor,
                                    endColor,
                                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                                )
                                content = builder
                            } else {
                                content = "URL $url is either safe or too new to be flagged."
                            }
                        } catch (th: Throwable) {
                            Logger("[CheckLinks]").error("Failed to check link $url", th)
                            content = "Failed to check URL $url. Proceed at your own risk."
                        }
                    }

                    val builder = SpannableStringBuilder(content)
                    if (data != null) builder.append("\n\nMore Info")

                    val urlIdx = builder.toString().indexOf(url)
                    if (urlIdx != -1) {
                        builder.setSpan(URLSpan(url), urlIdx, urlIdx + url.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }

                    data?.let {
                        builder.setSpan(object : ClickableSpan() {
                            override fun onClick(view: View) {
                                Utils.openPageWithProxy(view.context, MoreInfoModal(it))
                            }
                        }, builder.length - 9, builder.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }

                    Utils.mainThread.post {
                        text.movementMethod = LinkMovementMethod.getInstance()
                        text.text = builder
                    }
                }
            })
    }

    override fun stop(context: Context) {
        patcher.unpatchAll()
    }
}
    init {
        settingsTab = SettingsTab(
            CheckLinksSettings::class.java,
            SettingsTab.Type.PAGE
        ).withArgs(settings)
    }

    @SuppressLint("SetTextI18n")
    override fun start(ctx: Context) {
        var getBinding: Method? = null
        val dialogTextId = Utils.getResId("masked_links_body_text", "id")

        patcher.patch(
            b.a.a.g.a::class.java.getMethod("onViewBound", View::class.java),
            Hook { param ->
                val dialog = param.thisObject as AppDialog
                val url = dialog.arguments?.getString("WIDGET_SPOOPY_LINKS_DIALOG_URL")
                if (url == null) return@Hook

                if (getBinding == null) {
                    val methods = b.a.a.g.a::class.java.declaredMethods
                    for (m in methods) {
                        if (ViewBinding::class.java.isAssignableFrom(m.returnType)) {
                            Logger("CheckLinks").info("Found obfuscated getBinding(): ${m.name}()")
                            getBinding = m
                            break
                        }
                    }
                    if (getBinding == null) {
                        Logger("CheckLinks").error("Couldn't find obfuscated getBinding()", null)
                        return@Hook
                    }
                }
                
                val binding = getBinding!!.invoke(dialog) as ViewBinding
                val text = binding.root.findViewById<TextView>(dialogTextId)
                text.text = "Checking URL $url..."

                Utils.threadPool.execute {
                    var content: CharSequence = ""
                    var data: Map<String, Entry>? = null
                    val apiKey = settings.getString("apiKey", "")

                    if (apiKey.isEmpty()) {
                        content = "Failed to check URL $url. You didn't fill your API keys in."
                    } else {
                        try {
                            data = checkLink(url, apiKey)

                            var cleanCount = 0
                            var phishingCount = 0
                            var maliciousCount = 0
                            var otherCount = 0

                            for (v in data.values) {
                                if (v.result == "clean") {
                                    cleanCount++
                                } else if (v.result == "phishing") {
                                    phishingCount++
                                } else if (v.result == "malicious") {
                                    maliciousCount++
                                } else {
                                    otherCount++
                                }
                            }

                            val malicious = phishingCount + maliciousCount
                            if (malicious > 0) {
                                var likelihood = "possibly"
                                if (malicious > 2) {
                                    likelihood = "likely"
                                }
                                
                                val builder = SpannableStringBuilder()
                                builder.append("URL $url is $likelihood malicious. ")
                                
                                val startColor = builder.length
                                builder.append("$malicious")
                                val endColor = builder.length
                                
                                builder.append(" engines flagged it as malicious.")
                                
                                val balancedRed = Color.parseColor("#E53935")
                                builder.setSpan(
                                    ForegroundColorSpan(balancedRed),
                                    startColor,
                                    endColor,
                                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                                )
                                content = builder
                            } else {
                                content = "URL $url is either safe or too new to be flagged."
                            }
                        } catch (th: Throwable) {
                            Logger("[CheckLinks]").error("Failed to check link $url", th)
                            content = "Failed to check URL $url. Proceed at your own risk."
                        }
                    }

                    val finalBuilder = SpannableStringBuilder(content)
                    if (data != null) {
                        finalBuilder.append("\n\nMore Info")
                    }

                    val urlIdx = finalBuilder.toString().indexOf(url)
                    if (urlIdx != -1) {
                        finalBuilder.setSpan(URLSpan(url), urlIdx, urlIdx + url.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }

                    if (data != null) {
                        val clickable = object : ClickableSpan() {
                            override fun onClick(view: View) {
                                Utils.openPageWithProxy(view.context, MoreInfoModal(data))
                            }
                        }
                        finalBuilder.setSpan(clickable, finalBuilder.length - 9, finalBuilder.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }

                    Utils.mainThread.post {
                        text.movementMethod = LinkMovementMethod.getInstance()
                        text.text = finalBuilder
                    }
                }
            })
    }

    override fun stop(context: Context) {
        patcher.unpatchAll()
    }
}
                        val urlIdx = content.indexOf(url)
                        setSpan(URLSpan(url), urlIdx, urlIdx + url.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)

                        data?.let {
                            setSpan(object : ClickableSpan() {
                                override fun onClick(view: View) {
                                    Utils.openPageWithProxy(view.context, MoreInfoModal(it))
                                }
                            }, content.length - 9, content.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        }

                        Utils.mainThread.post {
                            text.movementMethod = LinkMovementMethod.getInstance()
                            text.text = this
                        }
                    }
                }
            })
    }

    override fun stop(context: Context) {
        patcher.unpatchAll()
    }
}
