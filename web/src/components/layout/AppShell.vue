<script setup lang="ts">
const mobileNavOpen = defineModel<boolean>('mobileNavOpen', { default: false })
</script>

<template>
  <el-container
    direction="vertical"
    class="min-h-screen lg:h-screen lg:overflow-hidden max-w-full overflow-x-clip"
    style="background-color: var(--bg-canvas); color: var(--text-primary)"
  >
    <!-- Full-width 60px Top Navigation Header -->
    <el-header height="60px" class="!p-0 shrink-0 z-20">
      <slot name="topbar" />
    </el-header>

    <!-- Lower Workspace Row: Desktop Aside + Scrollable Main -->
    <el-container class="flex-1 min-h-0 !flex-col lg:!flex-row lg:overflow-hidden">
      <el-aside
        width="auto"
        class="!hidden lg:!block !overflow-visible shrink-0 lg:h-full"
      >
        <slot name="sidebar" />
      </el-aside>

      <el-main class="!p-0 flex-1 min-w-0 min-h-0 overflow-x-clip lg:h-full lg:overflow-y-auto soc-scroll">
        <div class="p-4 md:p-5 space-y-4 max-w-[1600px] w-full mx-auto">
          <slot />
        </div>
      </el-main>
    </el-container>

    <!-- Mobile Navigation Drawer -->
    <el-drawer
      v-model="mobileNavOpen"
      direction="ltr"
      size="248px"
      :with-header="false"
      class="lg:hidden !p-0"
    >
      <div class="h-full -m-5">
        <slot name="mobile-sidebar" />
      </div>
    </el-drawer>
  </el-container>
</template>
