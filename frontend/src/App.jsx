import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout.jsx";
import Landing from "./pages/Landing.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Replay from "./pages/Replay.jsx";
import Fixed from "./pages/Fixed.jsx";
import QrGuard from "./pages/QrGuard.jsx";
import Results from "./pages/Results.jsx";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<Landing />} />
        <Route path="/analiz" element={<Dashboard />} />
        <Route path="/replay/:fid" element={<Replay />} />
        <Route path="/duzelis" element={<Fixed />} />
        <Route path="/qr-guard" element={<QrGuard />} />
        <Route path="/netice" element={<Results />} />
      </Route>
    </Routes>
  );
}
