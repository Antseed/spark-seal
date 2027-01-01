// Where a built Antseed checkout keeps the code these scripts run, and how they load it.
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** The version of the service's JSON lines (`PROTOCOL` in two-spark/verify.py). */
export const PROTOCOL = 3;

/** Where a module of Antseed's Colony code was built; gen-vectors.mjs also resolves its dependencies from there. */
export const colonyModulePath = (repo, file) => join(resolve(repo), 'packages/node/dist/colony-pool', file);

/** A module of Antseed's Colony code (packages/node). */
export const colonyModule = (repo, file) => import(pathToFileURL(colonyModulePath(repo, file)).href);

/** A module of Antseed's pool worker (plugins/provider-colony-pool), which relays to this service. */
export const poolWorkerModule = (repo, file) =>
  import(pathToFileURL(join(resolve(repo), 'plugins/provider-colony-pool/dist', file)).href);
