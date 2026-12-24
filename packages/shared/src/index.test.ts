import { describe, expect, it } from 'vitest';
import { HAVEN_ACCOUNT_LIMIT, HAVEN_PRODUCT_NAME } from './index';

describe('shared product constants', () => {
  it('declares the product identity and two-account limit', () => {
    expect(HAVEN_PRODUCT_NAME).toBe('HAVEN');
    expect(HAVEN_ACCOUNT_LIMIT).toBe(2);
  });
});
