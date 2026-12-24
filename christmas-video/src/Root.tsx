import React from 'react';
import {Composition} from 'remotion';
import {Christmas} from './Christmas';

export const Root: React.FC = () => (
  <Composition id="Christmas" component={Christmas} width={1080} height={1920} fps={30} durationInFrames={570} />
);
