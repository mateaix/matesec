<script setup lang="ts">
import { ref, watch } from 'vue'
import SectionPanel from '../common/SectionPanel.vue'
import { useI18n } from '../../i18n'

interface NoteItem {
  id: string
  timeMs: number
  text: string
}

const props = defineProps<{
  incidentId: string
}>()

const { t, formatTime } = useI18n()
const draft = ref('')
const notes = ref<NoteItem[]>([])

function storageKey(id: string) {
  return `matesec.notes.${id}`
}

function loadNotes(id: string) {
  try {
    const raw = localStorage.getItem(storageKey(id))
    notes.value = raw ? (JSON.parse(raw) as NoteItem[]) : []
  } catch {
    notes.value = []
  }
}

function saveNotes() {
  try {
    localStorage.setItem(storageKey(props.incidentId), JSON.stringify(notes.value))
  } catch {
    // ignore storage errors
  }
}

function addNote() {
  const text = draft.value.trim()
  if (!text) return
  notes.value.unshift({
    id: `${Date.now()}`,
    timeMs: Date.now(),
    text,
  })
  draft.value = ''
  saveNotes()
}

watch(() => props.incidentId, loadNotes, { immediate: true })
</script>

<template>
  <SectionPanel :title="t('analystNotesTitle')" padded>
    <div class="space-y-3">
      <div class="flex gap-2">
        <el-input
          v-model="draft"
          size="small"
          :placeholder="t('addNotePlaceholder')"
          @keyup.enter="addNote"
        />
        <el-button type="primary" plain size="small" @click="addNote">
          {{ t('addNoteBtn') }}
        </el-button>
      </div>

      <div v-if="notes.length" class="space-y-2.5 max-h-44 overflow-y-auto">
        <div
          v-for="note in notes"
          :key="note.id"
          class="flex items-start gap-2.5 p-2.5 rounded-md border"
          style="background-color: var(--bg-subtle); border-color: var(--border-hairline)"
        >
          <el-avatar :size="24" class="shrink-0 !text-[11px]">M</el-avatar>
          <div class="min-w-0 flex-1">
            <div class="text-[11px] tabular-nums" style="color: var(--text-muted)">
              {{ formatTime(note.timeMs, true) }}
            </div>
            <p class="text-[12.5px] mt-0.5 break-words" style="color: var(--text-primary)">
              {{ note.text }}
            </p>
          </div>
        </div>
      </div>

      <div v-else class="text-[12px] py-2 text-center" style="color: var(--text-muted)">
        {{ t('analystNotesEmpty') }}
      </div>
    </div>
  </SectionPanel>
</template>
