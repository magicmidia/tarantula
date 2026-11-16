<script setup lang="ts">
// A caixa da prova fresca de uma operação sensível (DEC-139): o código do autenticador com o segundo fator ligado, a senha atual
// com ele desligado. Os atributos do chamador (id, required, aria-*) vão ao campo; a classe e o tipo são os dos campos existentes.
defineOptions({ inheritAttrs: false });
const model = defineModel<string>({ required: true });
defineProps<{ factorOn: boolean }>();
</script>

<template>
  <input v-if="factorOn" v-bind="$attrs" v-model="model" class="ui-input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}">
  <input v-else v-bind="$attrs" v-model="model" class="ui-input" type="password" autocomplete="current-password" maxlength="1024">
</template>
