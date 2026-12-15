export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        // Theme-aware colors: resolved from CSS variables defined in styles.css
        // for [data-theme="dark"] (default) and [data-theme="light"].
        surface: "var(--cp-surface)", "on-surface": "var(--cp-on-surface)",
        "surface-panel": "var(--cp-surface-panel)", "on-surface-panel": "var(--cp-on-surface-panel)",
        "surface-muted": "var(--cp-surface-muted)", "on-surface-muted": "var(--cp-on-surface-muted)",
        "text-secondary": "var(--cp-text-secondary)", "text-muted": "var(--cp-text-muted)",
        border: "var(--cp-border)", "border-hover": "var(--cp-border-hover)",
        primary: "var(--cp-primary)", "on-primary": "var(--cp-on-primary)",
        "accent-blue": "var(--cp-accent-blue)",
        danger: "var(--cp-danger)", "danger-text": "var(--cp-danger-text)",
        "danger-surface": "var(--cp-danger-surface)", "on-danger-surface": "var(--cp-on-danger-surface)",
        warning: "var(--cp-warning)", "on-warning": "var(--cp-on-warning)",
        "warning-text": "var(--cp-warning-text)", "warning-surface": "var(--cp-warning-surface)",
        "on-warning-surface": "var(--cp-on-warning-surface)",
        success: "var(--cp-success)", "on-success": "var(--cp-on-success)",
        "success-text": "var(--cp-success-text)", "success-surface": "var(--cp-success-surface)",
        "on-success-surface": "var(--cp-on-success-surface)",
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
