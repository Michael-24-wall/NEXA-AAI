import React from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import Overview from './pages/Overview';
import Architecture from './pages/Architecture';
import Capabilities from './pages/Capabilities';
import Roadmap from './pages/Roadmap';
import NexaDemo from './pages/NexaDemo';
import Humanoid from './pages/Humanoid';

export default function App() {
  return (
    <Routes>
      <Route path="/presentation" element={<NexaDemo />} />
      <Route path="/demo" element={<Navigate to="/presentation" replace />} />
      <Route element={<Layout />}>
        <Route path="/" element={<Overview />} />
        <Route path="/architecture" element={<Architecture />} />
        <Route path="/capabilities" element={<Capabilities />} />
        <Route path="/roadmap" element={<Roadmap />} />
        <Route path="/humanoid" element={<Humanoid />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
