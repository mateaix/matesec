<template>
  <div
    class="min-h-screen lg:h-screen lg:overflow-hidden flex flex-col lg:flex-row"
    style="background-color: var(--bg-canvas); color: var(--text-primary)"
  >
    <slot name="sidebar" />

    <div class="flex-1 min-w-0 flex flex-col lg:h-full lg:overflow-hidden">
      <slot name="header" />

      <div class="flex-1 lg:overflow-y-auto min-h-0">
        <main class="p-5 md:p-7 space-y-6 max-w-[1440px] w-full mx-auto">
          <slot />
        </main>
      </div>
    </div>
  </div>
</template>
