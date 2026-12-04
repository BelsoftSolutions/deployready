// Detector-level tests assert each rule's own severity; the proven-only critical tier (tests/w3c-critical-tier.test.ts) is covered separately.
import { setCriticalTierEnabled } from '../src/analysis/criticalTier';

setCriticalTierEnabled(false);
