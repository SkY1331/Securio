import { useEffect, useMemo, useRef, useState } from 'react';
import Preview from './Preview';
import { listArchive } from '../api';
import { PREVIEW_MAX, errorMessage, formatSize, previewKind } from '../format';

const MAX_ROWS = 500; // lignes affichées ; au-delà, le filtre permet d'affiner

/** Contenu d'une archive chiffrée : chaque fichier se lit en mémoire, sans extraction. */
function ArchiveBrowser({ session }) {
  const [listing, setListing] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    let cancelled = false;
    listArchive(session)
      .then((l) => !cancelled && setListing(l))
      .catch((e) => !cancelled && setError(errorMessage(e)));
    return () => {
      cancelled = true;
    };
  }, [session]);

  const box = useRef(null);
  useEffect(() => {
    if (listing) box.current?.scrollIntoView({ block: 'center' });
  }, [listing]);

  const matches = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const files = listing?.files ?? [];
    return needle ? files.filter((f) => f.path.toLowerCase().includes(needle)) : files;
  }, [listing, filter]);

  if (error) return <p className="text-sm text-red-600">Erreur : {error}</p>;
  if (!listing) return <p className="text-sm text-gray-500">Lecture du contenu de l'archive…</p>;

  return (
    <div ref={box} className="space-y-2">
      <div className="flex flex-wrap justify-between items-center gap-2">
        <span className="text-xs text-gray-600">
          {listing.files.length} fichier(s) — cliquez sur un nom pour le lire
          {listing.skipped > 0 && ` · ${listing.skipped} élément(s) non sûrs ignorés`}
        </span>
        {listing.files.length > 10 && (
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            // Entrée ne doit pas soumettre le formulaire
            onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()}
            placeholder="Filtrer…"
            aria-label="Filtrer les fichiers de l'archive"
            className="px-2 py-1 border rounded-md text-sm"
          />
        )}
      </div>
      <ul className="border rounded-md bg-white divide-y max-h-60 overflow-auto text-sm">
        {matches.slice(0, MAX_ROWS).map((f) => {
          const readable = previewKind(f.path) && f.size <= PREVIEW_MAX;
          const active = selected?.index === f.index;
          return (
            <li key={f.index}>
              <button
                type="button"
                disabled={!readable}
                aria-pressed={active}
                onClick={() => setSelected(active ? null : f)}
                className={`w-full flex justify-between gap-3 px-3 py-1 text-left ${active ? 'bg-blue-50 font-medium' : ''} ${
                  readable ? 'hover:bg-gray-50' : 'text-gray-400'
                }`}
              >
                <span className="break-all">{f.path}</span>
                <span className="shrink-0 text-xs text-gray-500">
                  {!readable && (previewKind(f.path) ? 'trop volumineux · ' : 'non affichable · ')}
                  {formatSize(f.size)}
                </span>
              </button>
            </li>
          );
        })}
        {matches.length === 0 && <li className="px-3 py-1 text-gray-500">Aucun fichier.</li>}
      </ul>
      {(matches.length > MAX_ROWS || listing.truncated) && (
        <p className="text-xs text-amber-800">
          {matches.length > MAX_ROWS && `Seuls les ${MAX_ROWS} premiers sont affichés : utilisez le filtre. `}
          {listing.truncated && `Archive très volumineuse : seuls ses ${listing.files.length} premiers fichiers sont listés.`}
        </p>
      )}
      {selected && (
        <Preview
          key={selected.index}
          session={session}
          variant={0}
          entry={selected.index}
          name={selected.path}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  );
}

export default ArchiveBrowser;
