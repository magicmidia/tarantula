<script setup lang="ts">
// Erro de um campo (M7). O campo aponta para ele com aria-describedby="<id>" e aria-invalid.
defineProps<{ id: string; message?: string }>();
</script>

<template><p v-if="message" :id="id" class="field-error" role="alert">{{ message }}</p></template>
