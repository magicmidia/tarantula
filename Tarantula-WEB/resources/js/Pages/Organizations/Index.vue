<script setup lang="ts">
import AppLayout from '../../Components/AppLayout.vue';
import OrganizationsPanel from '../../Components/OrganizationsPanel.vue';

// A mesma lista de organizações também vive em Configurações > Organizações.
type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Organization = { id: string; name: string; status: 'active' | 'suspended'; revision: number };
defineProps<{ user: User | null; organizations: Organization[]; nextCursor?: string | null; serverState: 'ready' | 'unavailable'; success?: string | null }>();
</script>

<template>
  <AppLayout title="Organizações" :user="user" :server-state="serverState">
    <OrganizationsPanel :user="user" :organizations="organizations" :next-cursor="nextCursor" :server-state="serverState" :success="success" base-path="/organizations" />
  </AppLayout>
</template>
