import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App.jsx";
import { PrefsProvider } from "./i18n.jsx";
import { AppProvider } from "./state.jsx";
import "./styles.css";

createRoot(document.getElementById("root")).render(
  <BrowserRouter>
    <PrefsProvider>
      <AppProvider>
        <App />
      </AppProvider>
    </PrefsProvider>
  </BrowserRouter>
);
