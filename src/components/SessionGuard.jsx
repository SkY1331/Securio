import { useEffect, useState } from 'react';
import { touchSession } from '../api';

const WARN_AFTER = 4 * 60_000; // le cœur Rust efface la session après 5 min
const TOUCH_EVERY = 30_000;
const EVENTS = ['pointermove', 'pointerdown', 'keydown', 'wheel'];

/**
 * Prolonge la session tant que l'utilisateur lit (souris, clavier, molette) et
 * prévient avant l'effacement. L'activité à l'intérieur du lecteur PDF n'est pas
 * visible d'ici : l'avertissement permet alors de poursuivre.
 */
function SessionGuard({ session }) {
  const [idle, setIdle] = useState(false);

  useEffect(() => {
    let last = Date.now();
    let touched = last;
    let position = null;
    const onActivity = (e) => {
      // Le moteur web émet aussi des « pointermove » sans mouvement réel, quand la page
      // bouge sous un curseur immobile (par exemple à l'apparition de l'avertissement).
      if (e.type === 'pointermove') {
        const now = `${e.screenX},${e.screenY}`;
        const still = position === null || position === now;
        position = now;
        if (still) return;
      }
      last = Date.now();
      setIdle(false);
      if (last - touched > TOUCH_EVERY) {
        touched = last;
        touchSession(session).catch(() => {});
      }
    };
    const options = { capture: true, passive: true };
    EVENTS.forEach((e) => window.addEventListener(e, onActivity, options));
    const timer = setInterval(() => setIdle(Date.now() - last > WARN_AFTER), 5_000);
    return () => {
      clearInterval(timer);
      EVENTS.forEach((e) => window.removeEventListener(e, onActivity, options));
    };
  }, [session]);

  if (!idle) return null;
  return (
    <div role="alert" className="sticky top-2 z-10 p-2 rounded-md border border-amber-400 bg-amber-50 text-sm text-amber-900">
      Sans activité, le contenu sera effacé de la mémoire dans moins d'une minute.{' '}
      <button type="button" className="underline font-medium">
        Continuer la lecture
      </button>
    </div>
  );
}

export default SessionGuard;
