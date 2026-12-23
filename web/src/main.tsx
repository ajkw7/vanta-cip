import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { isStaticDemoMode } from './api/client';
import App from './App';
import { finishSso, takeSsoReturn } from './auth/sso';
import './index.css';

const ssoReturn = isStaticDemoMode()
  ? null
  : takeSsoReturn(window.location, window.history, import.meta.env.BASE_URL);
const ssoResult = ssoReturn && finishSso(ssoReturn);

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App ssoResult={ssoResult} />
  </StrictMode>,
);
