import { inspectUrlPrivacy } from '../util/url-privacy';
import { parseSrcset } from 'srcset';
import { isBackgroundProperty, readBackgroundUrls, readDeclarations, readInlineValue } from './css-background';
import {
  MAX_CSS_LENGTH,
  MAX_HTML_EVIDENCE_LENGTH,
  MAX_HTML_ITEMS,
  MAX_HTML_URL_LENGTH,
  MAX_SRCSET_LENGTH,
} from './html-limits';

export interface ResourceInfo {
  host?: string;
  kind: 'image' | 'srcset' | 'background';
  width?: number;
  height?: number;
  hidden: boolean;
  suspected: boolean;
  tracking?: boolean;
  personal?: boolean;
}

export interface HtmlPrivacy {
  resources: ResourceInfo[];
  remoteResources: number;
  possiblePixels: number;
  hostCount: number;
  resourceHost?: string;
  pixelHost?: string;
}

type Attributes = Record<string, string>;
const INLINE_PROPERTIES = new Set(['width', 'height', 'display', 'visibility', 'opacity']);

function dimension(style: { value: string } | undefined, attribute: string | undefined): number | undefined {
  if (style) {
    if (/^(?:0+(?:\.0+)?|\.0+)$/.test(style.value)) return 0;
    if (/^(?:\d+(?:\.\d+)?|\.\d+)px$/.test(style.value)) return Number.parseFloat(style.value);
    return undefined;
  }
  const value = attribute?.trim();
  return value && /^\d+(?:px)?$/i.test(value) ? Number.parseInt(value, 10) : undefined;
}

export function createHtmlPrivacyReader() {
  const resources = new Map<string, ResourceInfo>();
  const hosts = new Set<string>();
  let attempts = 0;
  let possiblePixels = 0;
  let resourceHost: string | undefined;
  let pixelHost: string | undefined;
  let limited = false;

  function record(raw: string, kind: ResourceInfo['kind'], size?: Pick<ResourceInfo, 'width' | 'height' | 'hidden' | 'suspected'>) {
    const value = raw.trim();
    if (!/^(?:https?:)?\/\/[^/\\\s]/i.test(value)) return;
    if (value.length > MAX_HTML_URL_LENGTH || ++attempts > MAX_HTML_ITEMS) {
      limited = true;
      return;
    }
    if (/[\u0000-\u001f\u007f\\]/.test(value)) return;

    let url: URL;
    try {
      url = new URL(value.startsWith('//') ? `https:${value}` : value);
    } catch {
      return;
    }
    const key = url.origin + url.pathname + url.search;
    const previous = resources.get(key);
    if (previous && (previous.suspected || !size?.suspected)) return;
    const host = url.hostname.replace(/\.$/, '');
    hosts.add(host);
    const example = host.length <= MAX_HTML_EVIDENCE_LENGTH ? host : undefined;
    resourceHost ??= example;
    const resource = { host: example, kind, hidden: false, suspected: false, ...size };
    const { tracking, personal } = inspectUrlPrivacy(value);
    resources.set(key, { ...resource, ...(tracking && { tracking }), ...(personal && { personal }) });
    if (resource.suspected) {
      possiblePixels++;
      pixelHost ??= example;
    }
  }

  function element(tag: string, attrs: Attributes, ancestorHidden: boolean, inheritedVisibility: boolean) {
    const properties = new Map<string, ReturnType<typeof readInlineValue>>();
    const backgrounds: string[] = [];
    if (attrs.style) {
      const incomplete = readDeclarations(attrs.style, false, (name, value) => {
        if (!isBackgroundProperty(name) && !INLINE_PROPERTIES.has(name)) return;
        if (value.length > MAX_CSS_LENGTH) {
          limited = true;
        } else if (isBackgroundProperty(name)) {
          if (readBackgroundUrls(value, url => backgrounds.push(url))) limited = true;
        } else {
          const property = readInlineValue(value);
          if (property.important || !properties.get(name)?.important) properties.set(name, property);
        }
      });
      if (incomplete) limited = true;
    }

    const opacity = properties.get('opacity')?.value ?? '';
    const hidesSubtree = Object.hasOwn(attrs, 'hidden') || properties.get('display')?.value === 'none' ||
      /^(?:0+(?:\.0+)?|\.0+)%?$/.test(opacity);
    const visibility = properties.get('visibility')?.value;
    const visibilityHidden = visibility === 'hidden' || (visibility !== 'visible' && inheritedVisibility);
    const hidden = hidesSubtree || visibilityHidden;
    const width = dimension(properties.get('width'), attrs.width);
    const height = dimension(properties.get('height'), attrs.height);
    // Area < 10 px² adapted from Fabian, Bender & Weimann (2015), §3.1, Table 5.
    // https://knowledge-firewall.de/assets/downloads/publikationen/109/Bender_Email_Tracking_in_online_marketing_Methods_Detection_and_Usage.pdf#page=7
    const tiny = width === 0 || height === 0 ||
      (width !== undefined && height !== undefined && width * height < 10);
    const details = { width, height, hidden: ancestorHidden || hidden, suspected: ancestorHidden || hidden || tiny };

    const image = tag === 'img' || (tag === 'input' && attrs.type?.toLowerCase() === 'image');
    if (image && attrs.src) record(attrs.src, 'image', details);
    if ((tag === 'img' || tag === 'source') && attrs.srcset) {
      if (attrs.srcset.length <= MAX_SRCSET_LENGTH) {
        const candidates = attrs.srcset.trim().replace(/[\t\r\n\f ]+/g, ' ');
        for (const { url } of parseSrcset(candidates)) record(url, 'srcset', details);
      } else {
        limited = true;
      }
    }
    if (attrs.background) record(attrs.background, 'background', details);
    for (const background of backgrounds) record(background, 'background', details);
    return { hidden, hidesSubtree, visibilityHidden };
  }

  function stylesheet(css: string) {
    const incomplete = readDeclarations(css, true, (name, value) => {
      if (isBackgroundProperty(name) && readBackgroundUrls(value, url => record(url, 'background'))) limited = true;
    });
    if (incomplete) limited = true;
  }

  function finish() {
    const privacy: HtmlPrivacy = {
      resources: [...resources.values()], remoteResources: resources.size, possiblePixels,
      hostCount: hosts.size, resourceHost, pixelHost,
    };
    return { privacy, limited };
  }

  return { element, stylesheet, finish };
}
