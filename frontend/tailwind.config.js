export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        surface: "#0F172A", "on-surface": "#F8FAFC",
        "surface-panel": "#1E293B", "on-surface-panel": "#F1F5F9",
        "surface-muted": "#0B1120", "on-surface-muted": "#94A3B8",
        "text-secondary": "#94A3B8", "text-muted": "#64748B",
        border: "#334155", "border-hover": "#475569",
        primary: "#2563EB", "on-primary": "#FFFFFF",
        "accent-blue": "#3B82F6",
        danger: "#DC2626", "danger-text": "#F87171", "danger-surface": "#2A1215", "on-danger-surface": "#FCA5A5",
        warning: "#D97706", "on-warning": "#0F172A", "warning-text": "#FBBF24", "warning-surface": "#2E2009", "on-warning-surface": "#FDE68A",
        success: "#16A34A", "on-success": "#272727", "success-text": "#4ADE80", "success-surface": "#0F291E", "on-success-surface": "#86EFAC",
      },
      borderRadius: { sm: "4px", DEFAULT: "8px", md: "8px", lg: "8px" },
      spacing: {
        "gutter-xs": "4px", "gutter-sm": "8px", "gutter-md": "16px",
        "gutter-lg": "24px", "gutter-xl": "32px", section: "48px",
      },
      fontFamily: {
        display: ["Inter", "sans-serif"], headline: ["Inter", "sans-serif"],
        title: ["Inter", "sans-serif"], body: ["Inter", "sans-serif"],
        label: ["Inter", "sans-serif"], mono: ["Source Code Pro", "monospace"],
      },
      fontSize: {
        "display-lg": ["36px", { lineHeight: "44px", letterSpacing: "-0.75px", fontWeight: "600" }],
        "display-lg-mobile": ["28px", { lineHeight: "36px", letterSpacing: "-0.5px", fontWeight: "600" }],
        "headline-md": ["20px", { lineHeight: "28px", letterSpacing: "-0.25px", fontWeight: "600" }],
        "title-md": ["16px", { lineHeight: "24px", fontWeight: "600" }],
        "body-lg": ["16px", { lineHeight: "24px", fontWeight: "400" }],
        "body-md": ["14px", { lineHeight: "20px", fontWeight: "400" }],
        "label-lg": ["14px", { lineHeight: "20px", fontWeight: "500" }],
        "label-sm": ["12px", { lineHeight: "16px", letterSpacing: "0.25px", fontWeight: "500" }],
        "mono-sm": ["13px", { lineHeight: "20px", fontWeight: "400" }],
      },
      transitionDuration: { "state-change": "120ms" },
    },
  },
};
