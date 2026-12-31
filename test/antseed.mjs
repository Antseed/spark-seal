// Where a built Antseed checkout keeps the Colony code these scripts run.
import { join, resolve } from 'node:path';

export const colonyModulePath = (repo, file) => join(resolve(repo), 'packages/node/dist/colony-pool', file);
