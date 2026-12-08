import fs from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { SigmaRule, SigmaRuleSchema } from '@sentinelops/shared';

export const loadSigmaRulesFromDir = async (rulesDir: string): Promise<SigmaRule[]> => {
  const entries = await fs.readdir(rulesDir);
  const yamlFiles = entries
    .filter((name) => name.endsWith('.yaml') || name.endsWith('.yml'))
    .sort();

  const rules: SigmaRule[] = [];
  for (const filename of yamlFiles) {
    const fullPath = path.join(rulesDir, filename);
    const rawText = await fs.readFile(fullPath, 'utf8');
    const parsed = parseYaml(rawText);
    const validated = SigmaRuleSchema.safeParse(parsed);
    if (!validated.success) {
      throw new Error(
        `Invalid Sigma rule in ${filename}: ${JSON.stringify(validated.error.flatten().fieldErrors)}`,
      );
    }
    rules.push(validated.data);
  }

  return rules;
};
