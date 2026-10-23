<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue';

// Menu ou popover ancorado a um botão. Painel em position: fixed para não ser cortado por cartões com overflow hidden.
const props = defineProps<{ label: string; menu?: boolean; align?: 'left' | 'right'; triggerClass?: string }>();
const open = ref(false);
const root = ref<HTMLElement | null>(null);
const trigger = ref<HTMLButtonElement | null>(null);
const panel = ref<HTMLElement | null>(null);
const position = ref<Record<string, string>>({});

function close(refocus = true) {
  open.value = false;
  if (refocus) trigger.value?.focus();
}
function focusables(): HTMLElement[] {
  return [...(panel.value?.querySelectorAll<HTMLElement>('button:not(:disabled), a[href], select, input') ?? [])];
}
function place() {
  const anchor = trigger.value?.getBoundingClientRect();
  if (!anchor || !panel.value) return;
  const height = panel.value.offsetHeight;
  const top = anchor.bottom + 4 + height > window.innerHeight && anchor.top - 4 - height > 0 ? anchor.top - 4 - height : anchor.bottom + 4;
  position.value = props.align === 'left'
    ? { top: `${top}px`, left: `${anchor.left}px` }
    : { top: `${top}px`, right: `${document.documentElement.clientWidth - anchor.right}px` };
}
async function toggle() {
  open.value = !open.value;
  if (!open.value) return;
  await nextTick();
  place();
  focusables()[0]?.focus();
}
function onKeydown(event: KeyboardEvent) {
  if (!open.value) return;
  if (event.key === 'Escape') { event.stopPropagation(); close(); return; }
  if (props.menu && ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
    event.preventDefault();
    const items = focusables();
    const index = items.indexOf(document.activeElement as HTMLElement);
    if (event.key === 'Home') items[0]?.focus();
    else if (event.key === 'End') items[items.length - 1]?.focus();
    else items[(index + (event.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]?.focus();
  }
}
function dismissOutside(event: Event) {
  if (open.value && root.value && !root.value.contains(event.target as Node)) open.value = false;
}
function onFocusOut(event: FocusEvent) {
  if (open.value && event.relatedTarget && root.value && !root.value.contains(event.relatedTarget as Node)) open.value = false;
}
function dismiss() { if (open.value) open.value = false; }

onMounted(() => {
  document.addEventListener('pointerdown', dismissOutside);
  window.addEventListener('scroll', dismiss, true);
  window.addEventListener('resize', dismiss);
});
onBeforeUnmount(() => {
  document.removeEventListener('pointerdown', dismissOutside);
  window.removeEventListener('scroll', dismiss, true);
  window.removeEventListener('resize', dismiss);
});
</script>

<template>
  <div ref="root" class="popmenu" @keydown="onKeydown" @focusout="onFocusOut">
    <button ref="trigger" type="button" :class="triggerClass ?? 'row-menu'" :aria-label="label" :aria-haspopup="menu ? 'menu' : undefined" :aria-expanded="open" @click="toggle">
      <slot name="trigger">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.8" /><circle cx="12" cy="12" r="1.8" /><circle cx="19" cy="12" r="1.8" /></svg>
      </slot>
    </button>
    <div v-if="open" ref="panel" class="popmenu-panel" :style="position" :role="menu ? 'menu' : 'group'" :aria-label="label">
      <slot :close="close" />
    </div>
  </div>
</template>
