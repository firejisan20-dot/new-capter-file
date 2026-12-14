package com.firejisan.capture

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.firejisan.capture.databinding.ItemLogBinding

class LogAdapter(
    private val onMajorLoginClick: (() -> Unit)? = null,
    private val onDecodeHexClick: ((String) -> Unit)? = null
) : ListAdapter<LogEntry, LogAdapter.LogViewHolder>(DiffCallback) {

    private val animatedIds = LinkedHashSet<Long>()
    private val expandedIds = HashSet<Long>()

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): LogViewHolder {
        val binding = ItemLogBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false
        )
        return LogViewHolder(binding)
    }

    override fun onBindViewHolder(holder: LogViewHolder, position: Int) {
        val entry = getItem(position)
        val shouldAnimate = animatedIds.add(entry.id)
        if (animatedIds.size > 600) {
            val iterator = animatedIds.iterator()
            if (iterator.hasNext()) {
                iterator.next()
                iterator.remove()
            }
        }
        val isExpanded = expandedIds.contains(entry.id)
        holder.bind(
            entry = entry,
            animateEntrance = shouldAnimate,
            expanded = isExpanded,
            onDecodeHexClick = onDecodeHexClick
        ) {
            if (entry.tag == PacketTag.MAJOR_LOGIN && onMajorLoginClick != null) {
                onMajorLoginClick.invoke()
                return@bind
            }

            val hasPayload = entry.decodedData.isNotBlank() ||
                (entry.requiresHex && (entry.fullHexCode.isNotBlank() || entry.rawHexPreview.isNotBlank()))
            if (hasPayload) {
                if (!expandedIds.add(entry.id)) {
                    expandedIds.remove(entry.id)
                }
                val idx = holder.bindingAdapterPosition
                if (idx != RecyclerView.NO_POSITION) {
                    notifyItemChanged(idx)
                }
            }
        }
    }

    override fun onViewRecycled(holder: LogViewHolder) {
        holder.itemView.animate().cancel()
        holder.itemView.alpha = 1f
        holder.itemView.translationY = 0f
        super.onViewRecycled(holder)
    }

    class LogViewHolder(
        private val binding: ItemLogBinding
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(
            entry: LogEntry,
            animateEntrance: Boolean,
            expanded: Boolean,
            onDecodeHexClick: ((String) -> Unit)?,
            onCardClick: () -> Unit
        ) {
            val context = binding.root.context

            binding.tvTime.text = entry.time
            binding.tvTag.text = entry.tag.label
            binding.tvHost.text = entry.host
            binding.tvFileBadge.text = entry.tag.fileName
            binding.tvDirection.text = entry.direction.label
            binding.tvSize.text = if (entry.sizeBytes > 0) formatSize(entry.sizeBytes) else "EVENT"
            binding.tvSummary.text = entry.summary

            if (entry.gameMode.isNotBlank()) {
                binding.tvGameMode.visibility = View.VISIBLE
                binding.tvGameMode.text = if (entry.modeId.isNotBlank()) {
                    "${entry.gameMode} • ID:${entry.modeId}"
                } else {
                    entry.gameMode
                }
            } else {
                binding.tvGameMode.visibility = View.GONE
            }

            if (entry.prefixOrCmd.isNotBlank()) {
                binding.tvPrefixCmd.visibility = View.VISIBLE
                binding.tvPrefixCmd.text = entry.prefixOrCmd
            } else {
                binding.tvPrefixCmd.visibility = View.GONE
            }

            if (entry.actionLabel.isNotBlank()) {
                binding.tvActionBadge.visibility = View.VISIBLE
                binding.tvActionBadge.text = entry.actionLabel.substringBefore(" (").take(22)
            } else {
                binding.tvActionBadge.visibility = View.GONE
            }

            val (tagBgColor, tagTextColor) = when (entry.tag) {
                PacketTag.MAJOR_LOGIN -> R.color.accent_bright_red to R.color.black
                PacketTag.LOBBY -> R.color.accent_red to R.color.white
                PacketTag.MATCH -> R.color.accent_bright_red to R.color.white
                PacketTag.MOVEMENT -> R.color.surface_elevated to R.color.accent_bright_red
                PacketTag.GUEST_GEN -> R.color.accent_dark_red to R.color.white
            }

            val tagBg = (binding.tvTag.background?.mutate() as? GradientDrawable)
                ?: GradientDrawable().apply { cornerRadius = 8f }
            tagBg.setColor(ContextCompat.getColor(context, tagBgColor))
            if (entry.tag == PacketTag.GUEST_GEN || entry.tag == PacketTag.MOVEMENT) {
                tagBg.setStroke(2, ContextCompat.getColor(context, R.color.accent_red))
            } else {
                tagBg.setStroke(0, 0)
            }
            binding.tvTag.background = tagBg
            binding.tvTag.setTextColor(ContextCompat.getColor(context, tagTextColor))

            binding.tvDirection.setTextColor(
                ContextCompat.getColor(
                    context,
                    if (entry.direction == PacketDirection.OUT) R.color.accent_bright_red else R.color.white
                )
            )

            val fullHex = if (entry.requiresHex) entry.fullHexCode.ifBlank { entry.rawHexPreview } else ""
            if (entry.decodedData.isNotBlank() || fullHex.isNotBlank()) {
                binding.layoutDecoded.visibility = View.VISIBLE
                binding.tvDecodedData.text = entry.decodedData.ifBlank { "Binary protocol frame (${entry.sizeBytes}B)" }
                binding.tvDecodedData.maxLines = when {
                    entry.tag == PacketTag.MAJOR_LOGIN -> 14
                    expanded -> 80
                    else -> 6
                }

                binding.btnCopyText.setOnClickListener {
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("Fire Jisan Text", entry.toExportTextBlock()))
                    Toast.makeText(context, R.string.toast_text_copied, Toast.LENGTH_SHORT).show()
                }

                if (entry.requiresHex && fullHex.isNotBlank()) {
                    binding.layoutHexBlock.visibility = View.VISIBLE
                    binding.tvFullHex.text = fullHex
                    binding.tvFullHex.maxLines = if (expanded) 40 else 3
                    binding.btnDecodeInPb.setOnClickListener {
                        onDecodeHexClick?.invoke(fullHex)
                    }
                    binding.btnCopyHex.setOnClickListener {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText("Fire Jisan Hex", fullHex))
                        Toast.makeText(context, R.string.toast_hex_copied, Toast.LENGTH_SHORT).show()
                    }
                } else {
                    binding.layoutHexBlock.visibility = View.GONE
                }
            } else {
                binding.layoutDecoded.visibility = View.GONE
            }

            binding.root.setOnClickListener { onCardClick() }
            binding.root.setOnLongClickListener {
                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Fire Jisan Packet", entry.toExportLine()))
                Toast.makeText(context, R.string.toast_packet_copied, Toast.LENGTH_SHORT).show()
                true
            }

            if (animateEntrance) {
                binding.root.animate().cancel()
                binding.root.alpha = 0f
                binding.root.translationY = -16f
                binding.root.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .setDuration(200L)
                    .start()
            } else {
                binding.root.alpha = 1f
                binding.root.translationY = 0f
            }
        }

        private fun formatSize(bytes: Int): String {
            return if (bytes >= 1024) {
                String.format("%.1f KB", bytes / 1024.0)
            } else {
                "$bytes B"
            }
        }
    }

    private object DiffCallback : DiffUtil.ItemCallback<LogEntry>() {
        override fun areItemsTheSame(oldItem: LogEntry, newItem: LogEntry): Boolean {
            return oldItem.id == newItem.id
        }

        override fun areContentsTheSame(oldItem: LogEntry, newItem: LogEntry): Boolean {
            return oldItem == newItem
        }
    }
}
