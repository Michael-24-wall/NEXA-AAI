/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#04070f',
          900: '#070c18',
          850: '#0a1120',
          800: '#0d1528',
          700: '#131e38',
          600: '#1b2a4d',
          500: '#263a66',
        },
        gold: {
          100: '#fbf3d9',
          200: '#f7e8bd',
          300: '#f2dc9b',
          400: '#e6c66f',
          500: '#d4af37',
          600: '#b18f2a',
          700: '#7f671f',
        },
        electric: {
          100: '#e3f2ff',
          200: '#c4e5ff',
          300: '#8fd0ff',
          400: '#56b4ff',
          500: '#2e8bff',
          600: '#1b6fe0',
          700: '#1253ad',
          800: '#0d3c82',
        },
        ink: {
          100: '#eef3ff',
          200: '#cfdaf0',
          300: '#a7b6d4',
          400: '#7c8dae',
          500: '#5b6b8c',
          600: '#3e4c69',
        },
        danger: '#ff5d6c',
        warn: '#ffb347',
        safe: '#3ddc97',
      },
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Consolas', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 40px -12px rgba(46,139,255,0.45)',
        gold: '0 0 30px -10px rgba(212,175,55,0.45)',
        panel: '0 24px 60px -30px rgba(0,0,0,0.9)',
      },
      backgroundImage: {
        'grid-faint':
          'linear-gradient(rgba(120,150,220,0.045) 1px, transparent 1px), linear-gradient(90deg, rgba(120,150,220,0.045) 1px, transparent 1px)',
      },
      animation: {
        'pulse-slow': 'pulse 4s cubic-bezier(0.4,0,0.6,1) infinite',
        'fade-up': 'fadeUp 0.5s ease-out both',
        'fade-in': 'fadeIn 0.4s ease-out both',
        'spin-slow': 'spin 22s linear infinite',
        'spin-slower': 'spin 40s linear infinite reverse',
        'scan': 'scan 2.4s ease-in-out infinite',
        'dash': 'dash 3s linear infinite',
      },
      keyframes: {
        fadeUp: {
          '0%': { opacity: '0', transform: 'translateY(10px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        scan: {
          '0%, 100%': { transform: 'translateY(0)', opacity: '0.25' },
          '50%': { transform: 'translateY(120px)', opacity: '0.8' },
        },
        dash: {
          '0%': { strokeDashoffset: '120' },
          '100%': { strokeDashoffset: '0' },
        },
      },
    },
  },
  plugins: [],
};
