import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:9443',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1200,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'vendor-echarts', test: /node_modules[\\/]echarts|node_modules[\\/]zrender/ },
            { name: 'vendor-element-plus', test: /node_modules[\\/]element-plus|node_modules[\\/]@element-plus/ },
            { name: 'vendor-vue', test: /node_modules[\\/]vue|node_modules[\\/]@vue/ },
          ],
        },
      },
    },
  },
})
