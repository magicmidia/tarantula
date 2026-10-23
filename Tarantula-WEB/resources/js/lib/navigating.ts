import { router } from '@inertiajs/vue3';
import { onBeforeUnmount, ref } from 'vue';

// true enquanto uma visita Inertia está em andamento (estado "carregando" das listas).
export function useNavigating() {
  const loading = ref(false);
  const stops = [
    router.on('start', () => { loading.value = true; }),
    router.on('finish', () => { loading.value = false; }),
  ];
  onBeforeUnmount(() => stops.forEach((stop) => stop()));
  return loading;
}
