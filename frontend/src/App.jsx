import React, { useEffect, useState } from 'react';
import { api } from './api/client';
import { Sidebar } from './components/Sidebar';
import { LandingPage } from './pages/LandingPage';
import { DashboardPage } from './pages/DashboardPage';
import { TextScannerPage } from './pages/TextScannerPage';
import { DocumentScannerPage } from './pages/DocumentScannerPage';
import { QRScannerPage } from './pages/QRScannerPage';
import { RedactionStudioPage } from './pages/RedactionStudioPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

export default function App() {
  const [activePage, setActivePage] = useState('landing');
  const [healthStatus, setHealthStatus] = useState(null);
  const [redactionDraft, setRedactionDraft] = useState({ text: '', scanId: null });

  useEffect(() => {
    api.health().then(setHealthStatus).catch(() => setHealthStatus({ status: 'offline' }));
  }, []);

  const handleSendToRedaction = (text, scanId = null) => {
    setRedactionDraft({ text, scanId });
    setActivePage('redaction');
  };

  return (
    <div className="min-h-screen flex bg-[#0B1020] cyber-grid-bg text-slate-100">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        healthStatus={healthStatus}
      />

      <main className="flex-1 min-w-0 p-6 md:p-8 lg:p-10 max-w-7xl mx-auto">
        {activePage === 'landing' && (
          <LandingPage
            onGetStarted={() => setActivePage('dashboard')}
            onNavigate={setActivePage}
          />
        )}
        {activePage === 'dashboard' && <DashboardPage onNavigate={setActivePage} />}
        {activePage === 'text-scanner' && (
          <TextScannerPage onSendToRedaction={handleSendToRedaction} />
        )}
        {activePage === 'document-scanner' && (
          <DocumentScannerPage onSendToRedaction={handleSendToRedaction} />
        )}
        {activePage === 'qr-scanner' && <QRScannerPage />}
        {activePage === 'redaction' && (
          <RedactionStudioPage
            initialText={redactionDraft.text}
            initialScanId={redactionDraft.scanId}
          />
        )}
        {activePage === 'reports' && <ReportsPage />}
        {activePage === 'settings' && <SettingsPage />}
      </main>
    </div>
  );
}
