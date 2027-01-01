import { defineComponent, h } from 'vue'

export const ThemeSunIcon = defineComponent({
  name: 'ThemeSunIcon',
  setup() {
    return () =>
      h(
        'svg',
        {
          viewBox: '0 0 24 24',
          fill: 'none',
          stroke: 'currentColor',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
          'aria-hidden': 'true',
        },
        [
          h('circle', { cx: '12', cy: '12', r: '4', fill: 'currentColor', 'fill-opacity': '0.16' }),
          h('path', {
            d: 'M12 2.5v2.2M12 19.3v2.2M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6',
          }),
        ],
      )
  },
})

export const ThemeMoonIcon = defineComponent({
  name: 'ThemeMoonIcon',
  setup() {
    return () =>
      h(
        'svg',
        {
          viewBox: '0 0 24 24',
          fill: 'none',
          stroke: 'currentColor',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
          'aria-hidden': 'true',
        },
        [
          h('path', {
            d: 'M20.2 14.6A8.4 8.4 0 1 1 9.4 3.8a6.7 6.7 0 0 0 10.8 10.8Z',
            fill: 'currentColor',
            'fill-opacity': '0.18',
          }),
          h('path', {
            d: 'M17.5 4.2v2.6M16.2 5.5h2.6',
          }),
        ],
      )
  },
})

export const ThemeSystemIcon = defineComponent({
  name: 'ThemeSystemIcon',
  setup() {
    return () =>
      h(
        'svg',
        {
          viewBox: '0 0 24 24',
          fill: 'none',
          stroke: 'currentColor',
          'stroke-width': '1.8',
          'stroke-linecap': 'round',
          'stroke-linejoin': 'round',
          'aria-hidden': 'true',
        },
        [
          h('rect', {
            x: '3',
            y: '4',
            width: '18',
            height: '12',
            rx: '2.2',
            fill: 'currentColor',
            'fill-opacity': '0.12',
          }),
          h('path', { d: 'M8 20h8M12 16v4' }),
        ],
      )
  },
})
