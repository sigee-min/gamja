import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import UserKvView from '@/views/user/UserKvView';

afterEach(() => vi.restoreAllMocks());

it('continues empty MATCH pages and opens binary keys without rewriting cursors', async () => {
  const user = userEvent.setup();
  const key = { type: 'bytes', value: [0, 255] };
  const cursor = '18446744073709551615';
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const path = String(input).split('/').pop();
    const body = JSON.parse(String(init?.body));
    expect(init?.method).toBe('POST');
    switch (path) {
      case 'containers':
        return Response.json({ containers: [{ id: 'alpha', name: 'alpha' }] });
      case 'collections':
        return Response.json({ collections: [{ id: '0', name: 'DB 0' }] });
      case 'page':
        expect(body.pattern).toBe('user:*');
        if (!body.cursor) return Response.json({ rows: [], next_cursor: cursor });
        expect(body.cursor).toBe(cursor);
        return Response.json({ rows: [[key]] });
      case 'item':
        expect(body.key).toEqual(key);
        return Response.json({ item: [
          { value: 'hash' }, { value: '123' },
          { value: [{ type: 'string', value: body.cursor ? 'second' : 'first' }, key] },
          body.cursor ? {} : { value: '8' }, { value: true },
        ] });
      default:
        throw Error('Unexpected request');
    }
  });
  render(<UserKvView locale="en" csrfToken="csrf" />);
  const choose = await screen.findByRole('combobox', { name: 'Cluster' });
  await user.click(choose);
  await user.click(await screen.findByRole('option', { name: 'alpha' }));
  await user.type(screen.getByLabelText('MATCH'), '{Home}user:');
  await user.click(screen.getByText('Scan keys'));
  await user.click(await screen.findByText('Next keys'));
  await user.click(await screen.findByText('0x00ff'));
  expect(await screen.findByText('hash · TTL 123 ms')).toBeInTheDocument();
  expect(screen.getByText('Values truncated at 256 KiB.')).toBeInTheDocument();
  await user.click(screen.getByText('Next values'));
  expect(await screen.findByText('second')).toBeInTheDocument();
  expect(fetch).toHaveBeenCalledTimes(6);
});
