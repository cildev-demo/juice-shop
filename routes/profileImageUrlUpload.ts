/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { lookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const redirectStatusCodes = new Set([301, 302, 303, 307, 308])
const maxRedirects = 5

function isPrivateIpv4 (address: string): boolean {
  const parts = address.split('.').map(Number)
  if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) {
    return true
  }
  const first = parts[0] ?? -1
  const second = parts[1] ?? -1
  const third = parts[2] ?? -1
  return first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 100 && second >= 64 && second <= 127) ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 0 && third === 0) ||
    (first === 192 && second === 0 && third === 2) ||
    (first === 192 && second === 88 && third === 99) ||
    (first === 192 && second === 168) ||
    (first === 198 && (second === 18 || second === 19)) ||
    (first === 198 && second === 51 && third === 100) ||
    (first === 203 && second === 0 && third === 113) ||
    first >= 224
}

function isPrivateIpv6 (address: string): boolean {
  const parts = address.toLowerCase().split(':')
  const first = Number.parseInt(parts[0] ?? '', 16)
  if (!Number.isInteger(first)) {
    return true
  }
  if ((first & 0xe000) !== 0x2000) {
    return true
  }
  const secondPart = parts[1]
  const second = secondPart === undefined || secondPart === '' ? 0 : Number.parseInt(secondPart, 16)
  if (first === 0x2001 && (second === 0 || second === 0x0db8)) {
    return true
  }
  if (first === 0x2002 && parts.length > 2) {
    const high = Number.parseInt(parts[1] ?? '', 16)
    const low = Number.parseInt(parts[2] ?? '', 16)
    if (Number.isInteger(high) && Number.isInteger(low)) {
      return isPrivateIpv4([high >> 8, high & 0xff, low >> 8, low & 0xff].join('.'))
    }
    return true
  }
  return false
}

function isPrivateIp (address: string): boolean {
  const version = isIP(address)
  if (version === 4) {
    return isPrivateIpv4(address)
  }
  if (version === 6) {
    return isPrivateIpv6(address)
  }
  return true
}

async function resolveSafeUrl (value: string): Promise<URL> {
  const parsed = new URL(value)
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http and https URLs are allowed')
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('URLs with embedded credentials are not allowed')
  }
  const hostname = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
    ? parsed.hostname.slice(1, -1)
    : parsed.hostname
  if (hostname === '') {
    throw new Error('URL host is required')
  }
  if (isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new Error('URL host is not allowed')
    }
    return parsed
  }
  const addresses = await lookup(hostname, { all: true })
  if (addresses.length === 0 || addresses.some(({ address }) => isPrivateIp(address))) {
    throw new Error('URL host is not allowed')
  }
  return parsed
}

async function fetchWithoutUnsafeRedirects (url: URL) {
  let target = url
  for (let redirects = 0; ; redirects++) {
    const response = await fetch(target, { redirect: 'manual' })
    if (!redirectStatusCodes.has(response.status)) {
      return response
    }
    if (redirects >= maxRedirects) {
      throw new Error('Too many redirects')
    }
    const location = response.headers.get('location')
    if (location === null) {
      throw new Error('Redirect response did not include a location')
    }
    target = await resolveSafeUrl(new URL(location, target).toString())
  }
}

function imageExtension (value: string): string {
  const candidate = value.split('.').pop()?.toLowerCase()
  if (candidate === 'jpeg') {
    return 'jpeg'
  }
  if (candidate === 'png') {
    return 'png'
  }
  if (candidate === 'svg') {
    return 'svg'
  }
  if (candidate === 'gif') {
    return 'gif'
  }
  return 'jpg'
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url === 'string' && url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (typeof url !== 'string') {
            throw new Error('imageUrl must be a string')
          }
          const safeUrl = await resolveSafeUrl(url)
          const response = await fetchWithoutUnsafeRedirects(safeUrl)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = imageExtension(url)
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
