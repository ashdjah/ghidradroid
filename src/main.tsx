import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import './styles-views.css';
import './styles-code.css';
import './styles-motion.css';
import './styles-report.css';
import './styles-compare.css';
import './styles-features.css';
import { SettingsProvider } from './ui/settings-context';
import App from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <SettingsProvider>
      <App />
    </SettingsProvider>
  </StrictMode>,
);
