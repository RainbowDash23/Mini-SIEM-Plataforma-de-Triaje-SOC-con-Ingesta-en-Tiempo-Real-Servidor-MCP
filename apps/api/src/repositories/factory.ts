import { AppConfig } from '../config/env.js';
import { InMemorySocRepository } from './inMemorySocRepository.js';
import { PostgresSocRepository } from './postgresSocRepository.js';
import { ISocRepository } from './socRepository.js';

export const createSocRepository = (config: AppConfig): ISocRepository => {
  if (config.storageMode === 'postgres' && config.databaseUrl) {
    return new PostgresSocRepository(config.databaseUrl, config.migrationsDir);
  }
  return new InMemorySocRepository();
};
