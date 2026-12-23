import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, startNewSession } from '../api/client';
import { cancelStepUp, confirmStepUp, isStepUpPending, withStepUp } from './stepUp';

const refusal = () => new ApiError(403, 'step up', { error: 'step up', code: 'step_up_required' });

describe('withStepUp', () => {
  afterEach(() => cancelStepUp());

  it('repeats the action once after the confirmation', async () => {
    const action = vi.fn().mockRejectedValueOnce(refusal()).mockResolvedValueOnce('done');
    const result = withStepUp(action);
    await vi.waitFor(() => expect(isStepUpPending()).toBe(true));
    expect(action).toHaveBeenCalledTimes(1);
    confirmStepUp();
    expect(await result).toBe('done');
    expect(isStepUpPending()).toBe(false);
  });

  it('gives up if the server refuses again', async () => {
    const action = vi.fn().mockImplementation(() => Promise.reject(refusal()));
    const result = withStepUp(action);
    await vi.waitFor(() => expect(isStepUpPending()).toBe(true));
    confirmStepUp();
    await expect(result).rejects.toMatchObject({ status: 403 });
    expect(action).toHaveBeenCalledTimes(2);
    expect(isStepUpPending()).toBe(false);
  });

  it('does not repeat the action after a cancellation or for another account', async () => {
    for (const end of [cancelStepUp, startNewSession]) {
      const action = vi.fn().mockRejectedValue(refusal());
      const result = withStepUp(action);
      await vi.waitFor(() => expect(isStepUpPending()).toBe(true));
      end();
      await expect(result).rejects.toThrow(/nothing/);
      expect(action).toHaveBeenCalledTimes(1);
    }
  });

  it('passes other errors on', async () => {
    const action = vi.fn().mockRejectedValue(new ApiError(403, 'read-only', { error: 'read-only' }));
    await expect(withStepUp(action)).rejects.toThrow('read-only');
    expect(isStepUpPending()).toBe(false);
  });
});
