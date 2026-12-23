import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

Element.prototype.scrollIntoView = vi.fn();
// jsdom has no dialog methods. Real modal behaviour is covered by the browser tests.
HTMLDialogElement.prototype.show = function () { this.open = true; };
HTMLDialogElement.prototype.showModal = function () { this.open = true; };
HTMLDialogElement.prototype.close = function () { this.open = false; };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
