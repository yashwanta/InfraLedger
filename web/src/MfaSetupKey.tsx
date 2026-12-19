import {useMemo} from 'react';
import {encodeQr,qrPath} from './qr';

// Authenticator setup: a QR code of the otpauth:// URI (drawn locally, no
// external service) plus the setup key for manual entry.
export function MfaSetupKey({seed,uri}:{seed:string;uri?:string}){
 const qr=useMemo(()=>{
  if(!uri||!uri.startsWith('otpauth://totp/'))return null;
  try{return qrPath(encodeQr(uri))}catch{return null}
 },[uri]);
 return <div className="mfa-setup">
  {qr&&<svg className="mfa-qr" viewBox={`0 0 ${qr.size} ${qr.size}`} role="img" aria-label="QR code for your authenticator app" shapeRendering="crispEdges"><rect width={qr.size} height={qr.size} fill="#fff"/><path d={qr.d} fill="#000"/></svg>}
  <div className="mfa-setup-key">
   {qr&&<p>Scan the QR code with your authenticator app, or enter this setup key manually:</p>}
   <div className="code-block">{seed}</div>
  </div>
 </div>
}
