/** BUILDConnect production Tailwind configuration. */
module.exports = {
  content: ["./templates/**/*.html", "./static/**/*.js"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        navy: {
          50: "#f0f4f8", 100: "#d9e2ec", 200: "#bcccdc", 300: "#9fb3c8",
          400: "#829ab1", 500: "#627d98", 600: "#486581", 700: "#334e68",
          800: "#243b53", 900: "#102a43", 950: "#0b1d30"
        },
        emerald: { DEFAULT: "#10b981" }
      }
    }
  },
  safelist: [
    { pattern: /^(bg|text|border|ring|from|via|to)-(slate|gray|red|green|emerald|blue|yellow|amber|orange|purple|indigo|navy)-(50|100|200|300|400|500|600|700|800|900|950)$/, variants: ["hover", "focus", "active"] }
  ],
  plugins: []
};
